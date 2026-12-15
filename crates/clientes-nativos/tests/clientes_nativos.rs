#![forbid(unsafe_code)]

//! Suíte de integração do domínio puro `clientes_nativos` (`CADERNO-9` / `M1-DOM-1`).
//!
//! Cobre:
//! - Migrações SQLite `057` (`nucleo.db`) e `009` (`eventos.db`) idempotentes 2× sobre a cadeia oficial
//!   e `001`–`003` + triggers de invariantes e imutabilidade append-only;
//! - Pareamento Commit-then-Reveal, Crockford Base32 (rejeitando ambíguos), SAS local, MITM e zero reuso;
//! - Refresh rotativo por família, janela de graça `30 s` (RAM + fallback pós-reinício), reuso
//!   revogando toda a família (`401 aparelho_revogado`) sem afetar aparelho irmão e trilha em `009`;
//! - Validação DPoP (`htm`, `htu`, `iat`, `ath`, `jti` anti-replay, JWK sem chave privada) e escopos;
//! - Desafios Nível 3 servidor-driven, lote `A5`, uso único (`409`/`410`), adulteração e bloqueios;
//! - Sincronização delta `g1:<n>` determinística e guarda estrita `A4`;
//! - Uploads retomáveis (`<= 200 MiB`), `offset` monotônico (`409`), SHA-256 integral, limpeza de
//!   órfãos e HTTP `Range 206`/`416` + ETag forte + anti-IDOR `404`;
//! - Push estritamente neutro, supressão (foco ativo, DND, preferência), dedup, `410 Gone`,
//!   backoff exponencial e espelhamento silencioso de leitura.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use nucleo_clientes_nativos::delta_e_a4::{
    CursorDelta, ModoDelta, MotivoRessincronizar, OrigemEntradaA4, PedidoGuardaA4,
    PedidoSincronizarDelta, rebaixar_origem_entrada, registrar_entrega_a4, sincronizar_delta,
    validar_guarda_a4,
};
use nucleo_clientes_nativos::migracoes_sql::{
    abrir_eventos_clientes_nativos, abrir_nucleo_clientes_nativos,
    aplicar_migracao_009_idempotente, aplicar_migracao_057_idempotente,
};
use nucleo_clientes_nativos::nivel3::{
    FatorNivel3, ItemAcaoNivel3, MetodoMutacaoHttp, PedidoConfirmarDesafioNivel3,
    PedidoCriarDesafioNivel3, ProvaFatorNivel3, VerificadorFatorNivel3, confirmar_desafio_nivel3,
    criar_desafio_nivel3, ler_desafio_nivel3, validar_rota_canonica_nivel3,
};
use nucleo_clientes_nativos::pareamento::{
    ACAO_NIVEL3_PAREAR_ADMIN, AssinadorServidor, CredencialPareamento,
    MAX_TENTATIVAS_INDICE_PUBLICO, ParametrosSasPareamento, PedidoCommitPareamento,
    PedidoConfirmacaoPareamento, PedidoCriarDesafioPareamento, PedidoRevealPareamento,
    VerificadorProvaPosse, calcular_compromisso_hex, calcular_hash_credencial_pareamento,
    confirmar_pareamento, criar_desafio_pareamento, criar_desafio_pareamento_com_sorteio,
    derivar_sas_4_digitos, fase1_commit_pareamento, fase2_revelar_pareamento,
    gerar_codigo_crockford_10, montar_item_nivel3_pareamento_admin, montar_mensagem_prova_posse,
    validar_codigo_crockford_10,
};
use nucleo_clientes_nativos::push::{
    CanalPush, CategoriaPush, EnvelopePushProvedor, EnviadorPush, MotivoSupressaoPush,
    PayloadPushNeutro, PedidoMarcarLeituraEspelhar, PedidoRegistrarAvisoPush,
    PedidoRegistrarInscricaoPush, PedidoRoteamentoPush, PreferenciasPush, RefOpacaPush,
    ResultadoEnvioPush, buscar_aviso_com_token_avisos, buscar_aviso_por_ref,
    derivar_collapse_id_opaco, enviar_push_neutro, esta_em_horario_silencio,
    marcar_leitura_e_espelhar, registrar_aviso_push, registrar_foco_ativo,
    registrar_inscricao_push, salvar_preferencias_push, validar_json_push_estritamente_neutro,
};
use nucleo_clientes_nativos::sessao_e_dpop::{
    BufferGracaRefresh, CODIGO_APARELHO_REVOGADO, ContextoDpop, PedidoRenovacaoSessao,
    PedidoValidarAcessoAparelho, VerificadorAssinaturaDpop, renovar_sessao, revogar_aparelho,
    validar_acesso_aparelho, validar_token_avisos, verificar_dpop, verificar_escopo_rota,
};
use nucleo_clientes_nativos::uploads::{
    ArmazemUpload, ArmazemUploadDisco, ArmazemUploadMemoria, ConfigUpload, DecisaoRange,
    DestinoUpload, PedidoCriarUpload, PedidoGravarChunkUpload, PoliticaConflitoUpload,
    TETO_UPLOAD_PADRAO_BYTES, avaliar_leitura_midia_com_range, avaliar_requisicao_range,
    concluir_upload, criar_sessao_upload, gerar_etag_forte_sha256, gravar_chunk_upload,
    limpar_uploads_orfaos_expirados, validar_etag_forte,
};
use nucleo_clientes_nativos::{
    AlgoritmoChaveAparelho, ErroClienteNativo, EscopoAparelho, PlataformaCliente, SegredoOpaco,
    b64url_codificar, calcular_hmac_sha256_hex, calcular_sha256_b64url, calcular_sha256_hex,
    decodificar_hex_estrito,
};
use nucleo_fundacao::{Cofre, conferir_integridade};
use sqlx::{Row, SqlitePool};

type Res = Result<(), Box<dyn std::error::Error>>;

const CHAVE_COFRE_TESTE: &str = "chave-mestra-teste-clientes-nativos-0123456789abcdef";
const AGORA_BASE: i64 = 1_760_000_000;

struct BancosTeste {
    _dir: tempfile::TempDir,
    nucleo: SqlitePool,
    eventos: SqlitePool,
}

async fn abrir_bancos_teste() -> Result<BancosTeste, Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let arq_nucleo = dir.path().join("nucleo.db");
    let arq_eventos = dir.path().join("eventos.db");
    let bn = abrir_nucleo_clientes_nativos(arq_nucleo.to_str().ok_or("path nucleo")?, 4).await?;
    let be = abrir_eventos_clientes_nativos(arq_eventos.to_str().ok_or("path eventos")?, 4).await?;
    Ok(BancosTeste {
        _dir: dir,
        nucleo: bn.pool,
        eventos: be.pool,
    })
}

async fn inserir_conta(
    pool: &SqlitePool,
    pessoa: &str,
    email: &str,
    papel: &str,
    escopo_acesso: &str,
    estado: &str,
) -> Res {
    let desativado_em: Option<i64> = if estado == "suspensa" {
        Some(AGORA_BASE)
    } else {
        None
    };
    sqlx::query(
        "INSERT INTO auth_contas \
         (pessoa, email, nome, papel, escopo_acesso, estado, origem_auth, senha_hash, \
          totp_segredo_enc, totp_ativo, criado_em, atualizado_em, desativado_em) \
         VALUES (?, ?, ?, ?, ?, ?, 'local', '$argon2id$v=19$m=65536,t=3,p=1$sal$hash', \
                 'v2:1:sal:iv:tag:segredo', 1, ?, ?, ?)",
    )
    .bind(pessoa)
    .bind(email)
    .bind(pessoa)
    .bind(papel)
    .bind(escopo_acesso)
    .bind(estado)
    .bind(AGORA_BASE)
    .bind(AGORA_BASE)
    .bind(desativado_em)
    .execute(pool)
    .await?;
    Ok(())
}

// =============================================================================
// Fakes determinísticos para traits criptográficos/externos (`M1-WIRE` plugs)
// =============================================================================

struct AssinadorHmacTeste {
    id: String,
    chave_pub: String,
    segredo: Vec<u8>,
}

impl AssinadorHmacTeste {
    fn novo(id: &str, segredo: &[u8]) -> Self {
        let chave_pub = calcular_sha256_b64url(segredo);
        Self {
            id: id.to_owned(),
            chave_pub,
            segredo: segredo.to_vec(),
        }
    }
}

impl AssinadorServidor for AssinadorHmacTeste {
    fn chave_id(&self) -> &str {
        &self.id
    }

    fn chave_publica_b64url(&self) -> &str {
        &self.chave_pub
    }

    fn assinar_compromisso(&self, mensagem_canonica: &[u8]) -> Result<Vec<u8>, ErroClienteNativo> {
        let hex = calcular_hmac_sha256_hex(&self.segredo, mensagem_canonica);
        decodificar_hex_estrito(&hex).ok_or_else(|| {
            ErroClienteNativo::erro_interno("teste_hmac", "falha ao decodificar hmac")
        })
    }
}

struct VerificadorHmacTeste;

impl VerificadorHmacTeste {
    fn assinar_posse(chave_publica_b64url: &str, mensagem: &[u8]) -> Vec<u8> {
        let hex = calcular_hmac_sha256_hex(chave_publica_b64url.as_bytes(), mensagem);
        decodificar_hex_estrito(&hex).unwrap_or_default()
    }

    fn construir_dpop_jwt(
        chave_publica_b64url: &str,
        jwk: serde_json::Value,
        jti: &str,
        htm: &str,
        htu: &str,
        iat: i64,
        ath: Option<&str>,
    ) -> Result<String, Box<dyn std::error::Error>> {
        let header = serde_json::json!({
            "typ": "dpop+jwt",
            "alg": AlgoritmoChaveAparelho::Ed25519.alg_dpop(),
            "jwk": jwk,
        });
        let mut payload = serde_json::json!({
            "jti": jti,
            "htm": htm,
            "htu": htu,
            "iat": iat,
        });
        if let Some(a) = ath {
            payload["ath"] = serde_json::Value::String(a.to_owned());
        }
        let h_b64 = b64url_codificar(&serde_json::to_vec(&header)?);
        let p_b64 = b64url_codificar(&serde_json::to_vec(&payload)?);
        let entrada = format!("{h_b64}.{p_b64}");
        let sig_hex = calcular_hmac_sha256_hex(chave_publica_b64url.as_bytes(), entrada.as_bytes());
        let sig_bytes = decodificar_hex_estrito(&sig_hex).ok_or("sig hex")?;
        let s_b64 = b64url_codificar(&sig_bytes);
        Ok(format!("{entrada}.{s_b64}"))
    }
}

impl VerificadorProvaPosse for VerificadorHmacTeste {
    fn verificar_posse(
        &self,
        _algoritmo: AlgoritmoChaveAparelho,
        chave_publica_b64url: &str,
        mensagem_canonica: &[u8],
        assinatura: &[u8],
    ) -> Result<bool, ErroClienteNativo> {
        let esperada = Self::assinar_posse(chave_publica_b64url, mensagem_canonica);
        Ok(assinatura == esperada.as_slice())
    }
}

impl VerificadorAssinaturaDpop for VerificadorHmacTeste {
    fn verificar_dpop_assinatura(
        &self,
        _algoritmo: AlgoritmoChaveAparelho,
        jwk_json: &serde_json::Value,
        chave_publica_registrada: &str,
        entrada_assinada: &[u8],
        assinatura: &[u8],
    ) -> Result<bool, ErroClienteNativo> {
        let jwk_x = jwk_json
            .get("x")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        if jwk_x != chave_publica_registrada {
            return Ok(false);
        }
        let esperada_hex =
            calcular_hmac_sha256_hex(chave_publica_registrada.as_bytes(), entrada_assinada);
        let esperada = decodificar_hex_estrito(&esperada_hex).unwrap_or_default();
        Ok(assinatura == esperada.as_slice())
    }
}

struct VerificadorNivel3Teste;

impl VerificadorFatorNivel3 for VerificadorNivel3Teste {
    fn verificar_fator(
        &self,
        pessoa: &str,
        desafio_id: &str,
        acao_hash_sha256: &str,
        fator: FatorNivel3,
        prova: &ProvaFatorNivel3,
        _agora_s: i64,
    ) -> Result<bool, ErroClienteNativo> {
        let esperado = format!(
            "{pessoa}:{desafio_id}:{acao_hash_sha256}:{}",
            fator.como_str()
        );
        Ok(prova.assinatura_ou_codigo == esperado.as_bytes())
    }
}

#[derive(Debug, Clone)]
struct RegistroEnvioPushTeste {
    canal: CanalPush,
    destino: String,
    json_enviado: String,
    collapse_id: Option<String>,
}

struct EnviadorPushTeste {
    respostas: Mutex<VecDeque<ResultadoEnvioPush>>,
    enviados: Mutex<Vec<RegistroEnvioPushTeste>>,
}

impl EnviadorPushTeste {
    fn novo(respostas: Vec<ResultadoEnvioPush>) -> Self {
        Self {
            respostas: Mutex::new(respostas.into_iter().collect()),
            enviados: Mutex::new(Vec::new()),
        }
    }

    fn capturados(&self) -> Vec<RegistroEnvioPushTeste> {
        self.enviados.lock().map(|v| v.clone()).unwrap_or_default()
    }
}

impl EnviadorPush for EnviadorPushTeste {
    fn enviar(
        &self,
        canal: CanalPush,
        destino: &str,
        envelope: &EnvelopePushProvedor,
        collapse_id: Option<&str>,
    ) -> Result<ResultadoEnvioPush, ErroClienteNativo> {
        let json_enviado = envelope.serializar_json_verificado()?;
        if let Ok(mut lista) = self.enviados.lock() {
            lista.push(RegistroEnvioPushTeste {
                canal,
                destino: destino.to_owned(),
                json_enviado,
                collapse_id: collapse_id.map(str::to_owned),
            });
        }
        let resp = self
            .respostas
            .lock()
            .ok()
            .and_then(|mut q| q.pop_front())
            .unwrap_or(ResultadoEnvioPush::Enviado { codigo_http: 200 });
        Ok(resp)
    }
}

async fn criar_e_confirmar_nivel3_pareamento_admin(
    bancos: &BancosTeste,
    pessoa: &str,
    item: ItemAcaoNivel3,
    agora_s: i64,
) -> Result<String, Box<dyn std::error::Error>> {
    let resumo = criar_desafio_nivel3(
        &bancos.nucleo,
        &bancos.eventos,
        PedidoCriarDesafioNivel3 {
            pessoa: pessoa.to_owned(),
            aparelho_origem_id: None,
            origem_http: "https://portal.exemplo.test".to_owned(),
            ip_prefixo: "203.0.113.0/24".to_owned(),
            acao_codigo: ACAO_NIVEL3_PAREAR_ADMIN.to_owned(),
            itens: vec![item.clone()],
            exige_fator_forte: true,
            ttl_s: 120,
            agora_s,
        },
    )
    .await?;
    let verificador = VerificadorNivel3Teste;
    let prova = ProvaFatorNivel3 {
        credencial_id: "pk-admin-parear".to_owned(),
        assinatura_ou_codigo: format!(
            "{pessoa}:{}:{}:passkey",
            resumo.desafio_id, resumo.acao_hash_sha256
        )
        .into_bytes(),
        verificacao_usuario_presente: true,
    };
    let comp = confirmar_desafio_nivel3(
        &bancos.nucleo,
        &bancos.eventos,
        &verificador,
        PedidoConfirmarDesafioNivel3 {
            pessoa: pessoa.to_owned(),
            aparelho_confirmador_id: None,
            desafio_id: resumo.desafio_id,
            acao_codigo: ACAO_NIVEL3_PAREAR_ADMIN.to_owned(),
            itens_executados: vec![item],
            fator: FatorNivel3::Passkey,
            prova,
            agora_s: agora_s + 1,
        },
    )
    .await?;
    Ok(comp.desafio_id)
}

async fn parear_aparelho_helper(
    bancos: &BancosTeste,
    pessoa: &str,
    nome: &str,
    plataforma: PlataformaCliente,
    escopo: EscopoAparelho,
    chave_seed: u8,
    agora_s: i64,
) -> Result<
    (nucleo_clientes_nativos::pareamento::AparelhoPareado, String),
    Box<dyn std::error::Error>,
> {
    let assinador = AssinadorHmacTeste::novo("srv-key-1", b"segredo-servidor-teste-ed25519-01");
    let verificador = VerificadorHmacTeste;

    let criado = criar_desafio_pareamento(
        &bancos.nucleo,
        &bancos.eventos,
        pessoa,
        escopo,
        120,
        "https://portal.exemplo.test",
        agora_s,
    )
    .await?;

    let chave_bytes = [chave_seed; 32];
    let chave_pub_b64 = b64url_codificar(&chave_bytes);
    let nonce_cliente = [chave_seed.wrapping_add(17); 32];
    let nonce_cliente_hex = nucleo_subir::c4::codificar_hex(&nonce_cliente);
    let compromisso = calcular_compromisso_hex(&chave_pub_b64, &nonce_cliente)?;
    let cred = CredencialPareamento::CodigoCurto(criado.codigo_curto.como_str()?.to_owned());

    let commit_resp = fase1_commit_pareamento(
        &bancos.nucleo,
        &bancos.eventos,
        &assinador,
        PedidoCommitPareamento {
            credencial: cred.clone(),
            compromisso_hash: compromisso.clone(),
            agora_s,
        },
    )
    .await?;

    let msg_posse = montar_mensagem_prova_posse(
        &commit_resp.desafio_id,
        &compromisso,
        &commit_resp.nonce_servidor_hex,
        &nonce_cliente_hex,
        AlgoritmoChaveAparelho::Ed25519,
        plataforma,
        nome,
    );
    let posse_sig = VerificadorHmacTeste::assinar_posse(&chave_pub_b64, &msg_posse);

    let reveal_resp = fase2_revelar_pareamento(
        &bancos.nucleo,
        &bancos.eventos,
        &verificador,
        PedidoRevealPareamento {
            desafio_id: commit_resp.desafio_id.clone(),
            chave_publica_b64url: chave_pub_b64.clone(),
            nonce_cliente_hex: nonce_cliente_hex.clone(),
            algoritmo: AlgoritmoChaveAparelho::Ed25519,
            plataforma,
            nome_aparelho: nome.to_owned(),
            prova_posse_assinatura: posse_sig,
            agora_s: agora_s + 2,
        },
    )
    .await?;
    assert_eq!(reveal_resp.desafio_id, commit_resp.desafio_id);
    // CM-10.3: SAS nunca trafega na resposta JSON da fase reveal
    let reveal_json = serde_json::to_string(&reveal_resp)?;
    assert!(!reveal_json.contains("\"sas\""));

    let cred_hash = calcular_hash_credencial_pareamento(&commit_resp.desafio_id, &cred)?;
    let sas_cliente = derivar_sas_4_digitos(&ParametrosSasPareamento {
        desafio_id: &commit_resp.desafio_id,
        compromisso_hash: &compromisso,
        chave_publica_aparelho_b64url: &chave_pub_b64,
        chave_publica_servidor_b64url: &commit_resp.chave_servidor_pub_b64url,
        credencial_hash: &cred_hash,
        nonce_cliente_hex: &nonce_cliente_hex,
        nonce_servidor_hex: &commit_resp.nonce_servidor_hex,
    });

    let desafio_nivel3_id = if escopo == EscopoAparelho::Admin {
        let item = montar_item_nivel3_pareamento_admin(
            &commit_resp.desafio_id,
            &chave_pub_b64,
            escopo,
            nome,
            plataforma,
        );
        Some(criar_e_confirmar_nivel3_pareamento_admin(bancos, pessoa, item, agora_s + 3).await?)
    } else {
        None
    };

    let pareado = confirmar_pareamento(
        &bancos.nucleo,
        &bancos.eventos,
        PedidoConfirmacaoPareamento {
            pessoa: pessoa.to_owned(),
            desafio_id: commit_resp.desafio_id,
            sas_digitado: sas_cliente,
            escopo_concedido: escopo,
            desafio_nivel3_id,
            ultimo_ip: "203.0.113.10".to_owned(),
            agora_s: agora_s + 5,
        },
    )
    .await?;

    Ok((pareado, chave_pub_b64))
}

// =============================================================================
// 1. Migrações SQLite 057 (nucleo.db) e 009 (eventos.db) — 2× idempotentes + triggers
// =============================================================================

#[tokio::test]
async fn migracoes_057_e_009_idempotentes_2x_e_triggers_append_only() -> Res {
    let bancos = abrir_bancos_teste().await?;

    // Reaplica 057 e 009 explicitamente 2 vezes sobre a cadeia oficial (046..057 / 001..009) com PRAGMAs ativos
    aplicar_migracao_057_idempotente(&bancos.nucleo).await?;
    aplicar_migracao_057_idempotente(&bancos.nucleo).await?;
    aplicar_migracao_009_idempotente(&bancos.eventos).await?;
    aplicar_migracao_009_idempotente(&bancos.eventos).await?;

    conferir_integridade(&bancos.nucleo).await?;
    conferir_integridade(&bancos.eventos).await?;

    // Confirma presença das tabelas 057 em nucleo.db (sem `uploads_sessoes_meta`: a 051 oficial vence)
    for tabela in [
        "dpop_jti_usados",
        "aparelhos_pareamento_meta",
        "aparelhos_refresh_graca",
        "desafios_nivel3_itens",
        "a4_entregas_cursor",
        "avisos_refs_push",
        "push_inscricoes_estado",
        "push_foco_ativo",
        "push_dedup_chaves",
        "midias_objetos",
    ] {
        let existe: Option<String> =
            sqlx::query("SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?")
                .bind(tabela)
                .fetch_optional(&bancos.nucleo)
                .await?
                .and_then(|r| r.try_get("name").ok());
        assert_eq!(
            existe.as_deref(),
            Some(tabela),
            "tabela 057 ausente: {tabela}"
        );
    }

    // Imutabilidade append-only em `eventos_seguranca_aparelhos` (009)
    sqlx::query(
        "INSERT INTO eventos_seguranca_aparelhos \
         (evento_tipo, pessoa, aparelho_id, detalhe_sanitizado_json, criado_em) \
         VALUES ('aparelho_revogado', 'leo', 'ap_1', '{}', ?)",
    )
    .bind(AGORA_BASE)
    .execute(&bancos.eventos)
    .await?;

    let upd_ev = sqlx::query(
        "UPDATE eventos_seguranca_aparelhos SET codigo_resultado = 'forjado' WHERE seq = 1",
    )
    .execute(&bancos.eventos)
    .await;
    assert!(
        upd_ev.is_err(),
        "UPDATE em eventos_seguranca_aparelhos deve ser bloqueado"
    );

    let del_ev = sqlx::query("DELETE FROM eventos_seguranca_aparelhos WHERE seq = 1")
        .execute(&bancos.eventos)
        .await;
    assert!(
        del_ev.is_err(),
        "DELETE em eventos_seguranca_aparelhos deve ser bloqueado"
    );

    // Imutabilidade append-only em `push_entregas` (009)
    sqlx::query(
        "INSERT INTO push_entregas \
         (inscricao_id, pessoa, canal, categoria, ref_opaca, estado, codigo_http, criado_em) \
         VALUES ('pi_1', 'leo', 'apns', 'aviso', '0123456789abcdef0123456789abcdef', 'enviado', 200, ?)",
    )
    .bind(AGORA_BASE)
    .execute(&bancos.eventos)
    .await?;

    assert!(
        sqlx::query("UPDATE push_entregas SET estado = 'suprimido' WHERE id = 1")
            .execute(&bancos.eventos)
            .await
            .is_err()
    );
    assert!(
        sqlx::query("DELETE FROM push_entregas WHERE id = 1")
            .execute(&bancos.eventos)
            .await
            .is_err()
    );

    // `eventos_consumo` proíbe UPDATE (009), mantendo poda DELETE da retenção (003)
    sqlx::query(
        "INSERT INTO eventos_consumo (seq_global, pessoa, nome, envelope_json, tamanho_bytes, criado_em) \
         VALUES (1, 'leo', 'teste.ev', '{}', 2, ?)",
    )
    .bind(AGORA_BASE)
    .execute(&bancos.eventos)
    .await?;
    assert!(
        sqlx::query("UPDATE eventos_consumo SET nome = 'adulterado' WHERE seq_global = 1")
            .execute(&bancos.eventos)
            .await
            .is_err()
    );

    // Trigger de bloqueio de conta so_apps em auth_desafios admin_nivel3
    inserir_conta(
        &bancos.nucleo,
        "apps_only",
        "apps@exemplo.test",
        "usuario",
        "so_apps",
        "ativa",
    )
    .await?;
    let ins_n3_so_apps = sqlx::query(
        "INSERT INTO auth_desafios \
         (id, tipo, pessoa, acao_codigo, acao_hash_sha256, criado_em, expira_em) \
         VALUES ('0123456789abcdef0123456789abcdef', 'admin_nivel3', 'apps_only', 'deploy', \
                 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', ?, ?)",
    )
    .bind(AGORA_BASE)
    .bind(AGORA_BASE + 60)
    .execute(&bancos.nucleo)
    .await;
    assert!(
        ins_n3_so_apps.is_err(),
        "trigger deve bloquear admin_nivel3 para conta so_apps"
    );

    Ok(())
}

// =============================================================================
// 2. Pareamento Commit-then-Reveal, Crockford Base32, SAS, MITM & Zero Reuso
// =============================================================================

#[tokio::test]
async fn pareamento_crockford_rejeita_ambiguos_e_mitm_queima_desafio() -> Res {
    // Validação estrita Crockford Base32 (10 símbolos, rejeitando I, L, O, U)
    for _ in 0..20 {
        let cod = gerar_codigo_crockford_10()?;
        assert_eq!(cod.len(), 10);
        assert!(!cod.chars().any(|c| matches!(c, 'I' | 'L' | 'O' | 'U')));
        assert_eq!(validar_codigo_crockford_10(&cod)?, cod);
    }
    assert_eq!(validar_codigo_crockford_10("ab12-cd34ef")?, "AB12CD34EF");
    for invalido in [
        "AB12IC34EF",
        "AB12LC34EF",
        "AB12OC34EF",
        "AB12UC34EF",
        "ab12ic34ef",
        "AB12",
        "AB12CD34EF9",
    ] {
        assert!(
            validar_codigo_crockford_10(invalido).is_err(),
            "código inválido deveria falhar: {invalido}"
        );
    }

    let bancos = abrir_bancos_teste().await?;
    inserir_conta(
        &bancos.nucleo,
        "leo",
        "leo@exemplo.test",
        "administrador",
        "completo",
        "ativa",
    )
    .await?;

    let assinador = AssinadorHmacTeste::novo("srv-1", b"segredo-srv-pareamento-01");
    let verificador = VerificadorHmacTeste;

    // 2A. Happy path + bloqueio de reuso + regra admin sem prova forte (só TOTP recusado)
    let criado = criar_desafio_pareamento(
        &bancos.nucleo,
        &bancos.eventos,
        "leo",
        EscopoAparelho::Admin,
        120,
        "https://portal.exemplo.test",
        AGORA_BASE,
    )
    .await?;

    let chave_pub = b64url_codificar(&[42u8; 32]);
    let nonce_cli = [7u8; 32];
    let nonce_cli_hex = nucleo_subir::c4::codificar_hex(&nonce_cli);
    let comp = calcular_compromisso_hex(&chave_pub, &nonce_cli)?;
    let cred_2a = CredencialPareamento::CodigoCurto(criado.codigo_curto.como_str()?.to_owned());

    let c_resp = fase1_commit_pareamento(
        &bancos.nucleo,
        &bancos.eventos,
        &assinador,
        PedidoCommitPareamento {
            credencial: cred_2a.clone(),
            compromisso_hash: comp.clone(),
            agora_s: AGORA_BASE + 1,
        },
    )
    .await?;

    let msg_posse = montar_mensagem_prova_posse(
        &c_resp.desafio_id,
        &comp,
        &c_resp.nonce_servidor_hex,
        &nonce_cli_hex,
        AlgoritmoChaveAparelho::Ed25519,
        PlataformaCliente::DesktopLinux,
        "Notebook Leo",
    );
    let r_resp = fase2_revelar_pareamento(
        &bancos.nucleo,
        &bancos.eventos,
        &verificador,
        PedidoRevealPareamento {
            desafio_id: c_resp.desafio_id.clone(),
            chave_publica_b64url: chave_pub.clone(),
            nonce_cliente_hex: nonce_cli_hex.clone(),
            algoritmo: AlgoritmoChaveAparelho::Ed25519,
            plataforma: PlataformaCliente::DesktopLinux,
            nome_aparelho: "Notebook Leo".to_owned(),
            prova_posse_assinatura: VerificadorHmacTeste::assinar_posse(&chave_pub, &msg_posse),
            agora_s: AGORA_BASE + 2,
        },
    )
    .await?;
    assert_eq!(r_resp.desafio_id, c_resp.desafio_id);
    assert!(!serde_json::to_string(&r_resp)?.contains("\"sas\""));

    let cred_2a_hash = calcular_hash_credencial_pareamento(&c_resp.desafio_id, &cred_2a)?;
    let sas_local = derivar_sas_4_digitos(&ParametrosSasPareamento {
        desafio_id: &c_resp.desafio_id,
        compromisso_hash: &comp,
        chave_publica_aparelho_b64url: &chave_pub,
        chave_publica_servidor_b64url: &c_resp.chave_servidor_pub_b64url,
        credencial_hash: &cred_2a_hash,
        nonce_cliente_hex: &nonce_cli_hex,
        nonce_servidor_hex: &c_resp.nonce_servidor_hex,
    });

    // Tentar confirmar `admin` sem desafio Nível 3 real (ex.: TOTP isolado) -> 403
    let err_totp = confirmar_pareamento(
        &bancos.nucleo,
        &bancos.eventos,
        PedidoConfirmacaoPareamento {
            pessoa: "leo".to_owned(),
            desafio_id: c_resp.desafio_id.clone(),
            sas_digitado: sas_local.clone(),
            escopo_concedido: EscopoAparelho::Admin,
            desafio_nivel3_id: None,
            ultimo_ip: "203.0.113.1".to_owned(),
            agora_s: AGORA_BASE + 3,
        },
    )
    .await;
    assert_eq!(err_totp.err().map(|e| e.status), Some(403));

    // Confirmar com desafio Nível 3 real (Passkey UV) -> ok
    let n3_id = criar_e_confirmar_nivel3_pareamento_admin(
        &bancos,
        "leo",
        montar_item_nivel3_pareamento_admin(
            &c_resp.desafio_id,
            &chave_pub,
            EscopoAparelho::Admin,
            "Notebook Leo",
            PlataformaCliente::DesktopLinux,
        ),
        AGORA_BASE + 3,
    )
    .await?;
    let pareado = confirmar_pareamento(
        &bancos.nucleo,
        &bancos.eventos,
        PedidoConfirmacaoPareamento {
            pessoa: "leo".to_owned(),
            desafio_id: c_resp.desafio_id.clone(),
            sas_digitado: sas_local.clone(),
            escopo_concedido: EscopoAparelho::Admin,
            desafio_nivel3_id: Some(n3_id.clone()),
            ultimo_ip: "203.0.113.1".to_owned(),
            agora_s: AGORA_BASE + 5,
        },
    )
    .await?;
    assert_eq!(pareado.escopo, EscopoAparelho::Admin);

    // Tentativa de reuso do desafio já confirmado -> 409
    let reuso = confirmar_pareamento(
        &bancos.nucleo,
        &bancos.eventos,
        PedidoConfirmacaoPareamento {
            pessoa: "leo".to_owned(),
            desafio_id: c_resp.desafio_id,
            sas_digitado: sas_local,
            escopo_concedido: EscopoAparelho::Operacao,
            desafio_nivel3_id: Some(n3_id),
            ultimo_ip: "203.0.113.1".to_owned(),
            agora_s: AGORA_BASE + 6,
        },
    )
    .await;
    assert_eq!(reuso.err().map(|e| e.status), Some(409));

    // 2B. MITM: compromisso divergente na fase 2 (reveal) queima imediatamente o desafio
    let d_mitm = criar_desafio_pareamento(
        &bancos.nucleo,
        &bancos.eventos,
        "leo",
        EscopoAparelho::Operacao,
        120,
        "https://portal.exemplo.test",
        AGORA_BASE + 10,
    )
    .await?;
    let chave_legit = b64url_codificar(&[11u8; 32]);
    let chave_atacante = b64url_codificar(&[99u8; 32]);
    let nonce_m = [5u8; 32];
    let comp_legit = calcular_compromisso_hex(&chave_legit, &nonce_m)?;

    let c_mitm = fase1_commit_pareamento(
        &bancos.nucleo,
        &bancos.eventos,
        &assinador,
        PedidoCommitPareamento {
            credencial: CredencialPareamento::CodigoCurto(
                d_mitm.codigo_curto.como_str()?.to_owned(),
            ),
            compromisso_hash: comp_legit.clone(),
            agora_s: AGORA_BASE + 11,
        },
    )
    .await?;

    let err_mitm = fase2_revelar_pareamento(
        &bancos.nucleo,
        &bancos.eventos,
        &verificador,
        PedidoRevealPareamento {
            desafio_id: c_mitm.desafio_id.clone(),
            chave_publica_b64url: chave_atacante.clone(),
            nonce_cliente_hex: nucleo_subir::c4::codificar_hex(&nonce_m),
            algoritmo: AlgoritmoChaveAparelho::Ed25519,
            plataforma: PlataformaCliente::Android,
            nome_aparelho: "MITM".to_owned(),
            prova_posse_assinatura: vec![1, 2, 3],
            agora_s: AGORA_BASE + 12,
        },
    )
    .await;
    let e_mitm = err_mitm.err().ok_or("deveria falhar MITM")?;
    assert_eq!(e_mitm.status, 409);
    assert_eq!(e_mitm.codigo, "pareamento_queimado");

    // Verifica que evento `pareamento_mitm_queimado` foi gravado em 009
    let qtd_mitm: i64 = sqlx::query(
        "SELECT COUNT(*) AS n FROM eventos_seguranca_aparelhos \
          WHERE evento_tipo = 'pareamento_mitm_queimado' AND referencia_id = ?",
    )
    .bind(&c_mitm.desafio_id)
    .fetch_one(&bancos.eventos)
    .await?
    .try_get("n")?;
    assert_eq!(qtd_mitm, 1);

    // 2C. 3 divergências de SAS queimam o desafio
    let d_sas = criar_desafio_pareamento(
        &bancos.nucleo,
        &bancos.eventos,
        "leo",
        EscopoAparelho::Operacao,
        120,
        "https://portal.exemplo.test",
        AGORA_BASE + 20,
    )
    .await?;
    let chave_s = b64url_codificar(&[77u8; 32]);
    let nonce_s = [8u8; 32];
    let nonce_s_hex = nucleo_subir::c4::codificar_hex(&nonce_s);
    let comp_s = calcular_compromisso_hex(&chave_s, &nonce_s)?;
    let cred_s = CredencialPareamento::CodigoCurto(d_sas.codigo_curto.como_str()?.to_owned());
    let cs = fase1_commit_pareamento(
        &bancos.nucleo,
        &bancos.eventos,
        &assinador,
        PedidoCommitPareamento {
            credencial: cred_s.clone(),
            compromisso_hash: comp_s.clone(),
            agora_s: AGORA_BASE + 21,
        },
    )
    .await?;
    let msg_s = montar_mensagem_prova_posse(
        &cs.desafio_id,
        &comp_s,
        &cs.nonce_servidor_hex,
        &nonce_s_hex,
        AlgoritmoChaveAparelho::Ed25519,
        PlataformaCliente::Ios,
        "iPhone Leo",
    );
    let _rs = fase2_revelar_pareamento(
        &bancos.nucleo,
        &bancos.eventos,
        &verificador,
        PedidoRevealPareamento {
            desafio_id: cs.desafio_id.clone(),
            chave_publica_b64url: chave_s.clone(),
            nonce_cliente_hex: nonce_s_hex.clone(),
            algoritmo: AlgoritmoChaveAparelho::Ed25519,
            plataforma: PlataformaCliente::Ios,
            nome_aparelho: "iPhone Leo".to_owned(),
            prova_posse_assinatura: VerificadorHmacTeste::assinar_posse(&chave_s, &msg_s),
            agora_s: AGORA_BASE + 22,
        },
    )
    .await?;
    let cred_s_hash = calcular_hash_credencial_pareamento(&cs.desafio_id, &cred_s)?;
    let sas_real_s = derivar_sas_4_digitos(&ParametrosSasPareamento {
        desafio_id: &cs.desafio_id,
        compromisso_hash: &comp_s,
        chave_publica_aparelho_b64url: &chave_s,
        chave_publica_servidor_b64url: &cs.chave_servidor_pub_b64url,
        credencial_hash: &cred_s_hash,
        nonce_cliente_hex: &nonce_s_hex,
        nonce_servidor_hex: &cs.nonce_servidor_hex,
    });
    let sas_errado = if sas_real_s == "0000" { "9999" } else { "0000" };
    for tentativa in 1..=3 {
        let err = confirmar_pareamento(
            &bancos.nucleo,
            &bancos.eventos,
            PedidoConfirmacaoPareamento {
                pessoa: "leo".to_owned(),
                desafio_id: cs.desafio_id.clone(),
                sas_digitado: sas_errado.to_owned(),
                escopo_concedido: EscopoAparelho::Operacao,
                desafio_nivel3_id: None,
                ultimo_ip: "203.0.113.1".to_owned(),
                agora_s: AGORA_BASE + 22 + tentativa,
            },
        )
        .await
        .err()
        .ok_or("SAS errado deve falhar")?;
        if tentativa < 3 {
            assert_eq!(err.codigo, "sas_divergente");
        } else {
            assert_eq!(err.codigo, "pareamento_queimado");
        }
    }

    Ok(())
}

// =============================================================================
// 3. Refresh Rotativo + Graça 30 s (RAM + Pós-reinício) + Reuso -> 401 aparelho_revogado
// =============================================================================

#[tokio::test]
async fn sessao_refresh_graca_30s_fallback_e_reuso_revoga_familia_mantendo_irmao() -> Res {
    let bancos = abrir_bancos_teste().await?;
    inserir_conta(
        &bancos.nucleo,
        "leo",
        "leo@exemplo.test",
        "administrador",
        "completo",
        "ativa",
    )
    .await?;

    let cofre = Arc::new(Cofre::novo(CHAVE_COFRE_TESTE));
    let buffer_graca = BufferGracaRefresh::novo(Arc::clone(&cofre))?;
    let verificador = VerificadorHmacTeste;
    let url_renovar = "https://portal.exemplo.test/api/v1/aparelhos/renovar";

    let (cel, chave_cel) = parear_aparelho_helper(
        &bancos,
        "leo",
        "Celular Leo",
        PlataformaCliente::Ios,
        EscopoAparelho::Operacao,
        10,
        AGORA_BASE,
    )
    .await?;
    let (desk, chave_desk) = parear_aparelho_helper(
        &bancos,
        "leo",
        "Desktop Leo",
        PlataformaCliente::DesktopLinux,
        EscopoAparelho::Admin,
        20,
        AGORA_BASE + 10,
    )
    .await?;

    let rt1 = cel.tokens.refresh_token.como_str()?.to_owned();
    let jwk_cel = serde_json::json!({ "kty": "OKP", "crv": "Ed25519", "x": chave_cel });
    let jwk_desk = serde_json::json!({ "kty": "OKP", "crv": "Ed25519", "x": chave_desk });

    // 3A. Rotação normal rt1 -> rt2
    let t_rot = AGORA_BASE + 100;
    let dpop1 = VerificadorHmacTeste::construir_dpop_jwt(
        &chave_cel,
        jwk_cel.clone(),
        "jti-renovar-001",
        "POST",
        url_renovar,
        t_rot,
        Some(&calcular_sha256_b64url(rt1.as_bytes())),
    )?;
    let rot1 = renovar_sessao(
        &bancos.nucleo,
        &bancos.eventos,
        &buffer_graca,
        &verificador,
        PedidoRenovacaoSessao {
            refresh_token: &rt1,
            prova_dpop_jwt: &dpop1,
            url_renovacao: url_renovar,
            rotacionar_avisos_token: false,
            agora_s: t_rot,
        },
    )
    .await?;
    assert!(!rot1.reutilizou_janela_graca);
    assert_eq!(rot1.familia_id, cel.tokens.familia_id);
    let rt2 = rot1.refresh_token.como_str()?.to_owned();
    let at2 = rot1.access_token.como_str()?.to_owned();

    // 3B. Janela de graça 30 s em RAM (no limite exato +30 s!): devolve o MESMO par (at2, rt2)
    let dpop_graca = VerificadorHmacTeste::construir_dpop_jwt(
        &chave_cel,
        jwk_cel.clone(),
        "jti-renovar-002",
        "POST",
        url_renovar,
        t_rot + 30,
        Some(&calcular_sha256_b64url(rt1.as_bytes())),
    )?;
    let graca = renovar_sessao(
        &bancos.nucleo,
        &bancos.eventos,
        &buffer_graca,
        &verificador,
        PedidoRenovacaoSessao {
            refresh_token: &rt1,
            prova_dpop_jwt: &dpop_graca,
            url_renovacao: url_renovar,
            rotacionar_avisos_token: false,
            agora_s: t_rot + 30,
        },
    )
    .await?;
    assert!(graca.reutilizou_janela_graca);
    assert_eq!(graca.familia_id, rot1.familia_id);
    assert_eq!(graca.refresh_token.como_str()?, rt2);
    assert_eq!(graca.access_token.como_str()?, at2);

    // 3C. Simula reinício do servidor dentro dos 30 s (limpa RAM): fallback CM-12.3 mantém a mesma família
    buffer_graca.limpar_tudo().await;
    let dpop_fb = VerificadorHmacTeste::construir_dpop_jwt(
        &chave_cel,
        jwk_cel.clone(),
        "jti-renovar-003",
        "POST",
        url_renovar,
        t_rot + 25,
        Some(&calcular_sha256_b64url(rt1.as_bytes())),
    )?;
    let fb = renovar_sessao(
        &bancos.nucleo,
        &bancos.eventos,
        &buffer_graca,
        &verificador,
        PedidoRenovacaoSessao {
            refresh_token: &rt1,
            prova_dpop_jwt: &dpop_fb,
            url_renovacao: url_renovar,
            rotacionar_avisos_token: false,
            agora_s: t_rot + 25,
        },
    )
    .await?;
    assert!(fb.reutilizou_janela_graca);
    assert_eq!(fb.familia_id, cel.tokens.familia_id);
    let rt2_fb = fb.refresh_token.como_str()?.to_owned();
    assert_ne!(
        rt2_fb, rt2,
        "fallback pós-reinício revoga sucessor não usado e emite novo"
    );

    // 3D. Reuso de rt1 FORA da janela de 30 s (t + 31 s) -> 401 aparelho_revogado + evento 009
    let dpop_reuso = VerificadorHmacTeste::construir_dpop_jwt(
        &chave_cel,
        jwk_cel.clone(),
        "jti-renovar-004",
        "POST",
        url_renovar,
        t_rot + 31,
        Some(&calcular_sha256_b64url(rt1.as_bytes())),
    )?;
    let err_reuso = renovar_sessao(
        &bancos.nucleo,
        &bancos.eventos,
        &buffer_graca,
        &verificador,
        PedidoRenovacaoSessao {
            refresh_token: &rt1,
            prova_dpop_jwt: &dpop_reuso,
            url_renovacao: url_renovar,
            rotacionar_avisos_token: false,
            agora_s: t_rot + 31,
        },
    )
    .await
    .err()
    .ok_or("reuso fora da graça deve revogar")?;
    assert_eq!(err_reuso.status, 401);
    assert_eq!(err_reuso.codigo, CODIGO_APARELHO_REVOGADO);

    // Evento imutável `refresh_reuso_revogado` registrado em 009
    let qtd_ev: i64 = sqlx::query(
        "SELECT COUNT(*) AS n FROM eventos_seguranca_aparelhos \
          WHERE evento_tipo = 'refresh_reuso_revogado' AND aparelho_id = ?",
    )
    .bind(&cel.aparelho_id)
    .fetch_one(&bancos.eventos)
    .await?
    .try_get("n")?;
    assert_eq!(qtd_ev, 1);

    // Sucessor rt2_fb e token avisos:ler do celular agora devolvem 401 aparelho_revogado
    let dpop_pos = VerificadorHmacTeste::construir_dpop_jwt(
        &chave_cel,
        jwk_cel,
        "jti-renovar-005",
        "POST",
        url_renovar,
        t_rot + 35,
        Some(&calcular_sha256_b64url(rt2_fb.as_bytes())),
    )?;
    let err_rt2 = renovar_sessao(
        &bancos.nucleo,
        &bancos.eventos,
        &buffer_graca,
        &verificador,
        PedidoRenovacaoSessao {
            refresh_token: &rt2_fb,
            prova_dpop_jwt: &dpop_pos,
            url_renovacao: url_renovar,
            rotacionar_avisos_token: false,
            agora_s: t_rot + 35,
        },
    )
    .await
    .err()
    .ok_or("rt2_fb deve estar revogado")?;
    assert_eq!(err_rt2.status, 401);
    assert_eq!(err_rt2.codigo, CODIGO_APARELHO_REVOGADO);

    let err_av = validar_token_avisos(
        &bancos.nucleo,
        cel.tokens.avisos_token.como_str()?,
        "GET",
        "/api/v1/avisos/0123456789abcdef0123456789abcdef",
        t_rot + 35,
    )
    .await
    .err()
    .ok_or("avisos:ler do celular revogado deve retornar 401")?;
    assert_eq!(err_av.status, 401);
    assert_eq!(err_av.codigo, CODIGO_APARELHO_REVOGADO);

    // Aparelho irmão (Desktop) continua 100% operacional!
    let at_desk = desk.tokens.access_token.como_str()?;
    let url_api = "https://portal.exemplo.test/api/v1/sessoes?limite=10";
    let dpop_desk = VerificadorHmacTeste::construir_dpop_jwt(
        &chave_desk,
        jwk_desk,
        "jti-desk-001",
        "GET",
        "https://portal.exemplo.test/api/v1/sessoes",
        t_rot + 36,
        Some(&calcular_sha256_b64url(at_desk.as_bytes())),
    )?;
    let sessao_desk = validar_acesso_aparelho(
        &bancos.nucleo,
        &bancos.eventos,
        &verificador,
        PedidoValidarAcessoAparelho {
            access_token: at_desk,
            prova_dpop_jwt: &dpop_desk,
            metodo_http: "GET",
            url_requisicao: url_api,
            agora_s: t_rot + 36,
        },
    )
    .await?;
    assert_eq!(sessao_desk.aparelho_id, desk.aparelho_id);
    assert_eq!(sessao_desk.escopo_aparelho, EscopoAparelho::Admin);

    Ok(())
}

// =============================================================================
// 4. Validador DPoP (replay, ath, htu, iat, JWK privado) e Escopos
// =============================================================================

#[tokio::test]
async fn dpop_anti_replay_ath_htu_jwk_privado_e_escopos() -> Res {
    let bancos = abrir_bancos_teste().await?;
    inserir_conta(
        &bancos.nucleo,
        "leo",
        "leo@exemplo.test",
        "administrador",
        "completo",
        "ativa",
    )
    .await?;

    let (ap, chave_ap) = parear_aparelho_helper(
        &bancos,
        "leo",
        "Tablet Leitura",
        PlataformaCliente::Android,
        EscopoAparelho::Leitura,
        33,
        AGORA_BASE,
    )
    .await?;
    let verificador = VerificadorHmacTeste;
    let at = ap.tokens.access_token.como_str()?;
    let ath_ok = calcular_sha256_b64url(at.as_bytes());
    let jwk_ok = serde_json::json!({ "kty": "OKP", "crv": "Ed25519", "x": chave_ap });
    let url_req = "https://portal.exemplo.test/api/v1/conversas?pagina=2#topo";
    let htu_norm = "https://portal.exemplo.test/api/v1/conversas";
    let t = AGORA_BASE + 50;

    // 4A. Válido (normaliza query/fragmento da URL esperada)
    let jwt_ok = VerificadorHmacTeste::construir_dpop_jwt(
        &chave_ap,
        jwk_ok.clone(),
        "jti-unico-0001",
        "GET",
        htu_norm,
        t,
        Some(&ath_ok),
    )?;
    let ctx = ContextoDpop {
        aparelho_id: &ap.aparelho_id,
        algoritmo_registrado: AlgoritmoChaveAparelho::Ed25519,
        chave_publica_registrada: &chave_ap,
        metodo_esperado: "GET",
        url_esperada: url_req,
        token_vinculado: Some(at),
        agora_s: t,
    };
    let ver = verificar_dpop(
        &bancos.nucleo,
        Some(&bancos.eventos),
        Some("leo"),
        &jwt_ok,
        &verificador,
        &ctx,
    )
    .await?;
    assert_eq!(ver.jti, "jti-unico-0001");

    // 4B. Replay do mesmo jti -> 401 dpop_replay
    let err_replay = verificar_dpop(
        &bancos.nucleo,
        Some(&bancos.eventos),
        Some("leo"),
        &jwt_ok,
        &verificador,
        &ctx,
    )
    .await
    .err()
    .ok_or("replay de jti deve ser recusado")?;
    assert_eq!(err_replay.status, 401);
    assert_eq!(err_replay.codigo, "dpop_replay");

    // 4C. ath divergente -> 401
    let jwt_ath_ruim = VerificadorHmacTeste::construir_dpop_jwt(
        &chave_ap,
        jwk_ok.clone(),
        "jti-unico-0002",
        "GET",
        htu_norm,
        t,
        Some(&calcular_sha256_b64url(b"outro-token-qualquer")),
    )?;
    assert_eq!(
        verificar_dpop(
            &bancos.nucleo,
            None,
            None,
            &jwt_ath_ruim,
            &verificador,
            &ctx
        )
        .await
        .err()
        .map(|e| e.codigo),
        Some("dpop_ath_divergente".to_owned())
    );

    // 4D. htu com query embutida ou rota errada -> 401
    let jwt_htu_query = VerificadorHmacTeste::construir_dpop_jwt(
        &chave_ap,
        jwk_ok.clone(),
        "jti-unico-0003",
        "GET",
        "https://portal.exemplo.test/api/v1/conversas?x=1",
        t,
        Some(&ath_ok),
    )?;
    assert_eq!(
        verificar_dpop(
            &bancos.nucleo,
            None,
            None,
            &jwt_htu_query,
            &verificador,
            &ctx
        )
        .await
        .err()
        .map(|e| e.status),
        Some(401)
    );

    // 4E. iat fora de ±60 s -> 401
    let jwt_velho = VerificadorHmacTeste::construir_dpop_jwt(
        &chave_ap,
        jwk_ok.clone(),
        "jti-unico-0004",
        "GET",
        htu_norm,
        t - 61,
        Some(&ath_ok),
    )?;
    assert_eq!(
        verificar_dpop(&bancos.nucleo, None, None, &jwt_velho, &verificador, &ctx)
            .await
            .err()
            .map(|e| e.codigo),
        Some("dpop_iat_fora_da_janela".to_owned())
    );

    // 4F. JWK expondo campo privado "d" -> 401
    let jwk_privado =
        serde_json::json!({ "kty": "OKP", "crv": "Ed25519", "x": chave_ap, "d": "segredo" });
    let jwt_priv = VerificadorHmacTeste::construir_dpop_jwt(
        &chave_ap,
        jwk_privado,
        "jti-unico-0005",
        "GET",
        htu_norm,
        t,
        Some(&ath_ok),
    )?;
    assert_eq!(
        verificar_dpop(&bancos.nucleo, None, None, &jwt_priv, &verificador, &ctx)
            .await
            .err()
            .map(|e| e.codigo),
        Some("dpop_jwk_privado_proibido".to_owned())
    );

    // 4G. Escopo `leitura` e `avisos:ler`
    let jwt_sess = VerificadorHmacTeste::construir_dpop_jwt(
        &chave_ap,
        jwk_ok,
        "jti-unico-0006",
        "GET",
        htu_norm,
        t,
        Some(&ath_ok),
    )?;
    let sess = validar_acesso_aparelho(
        &bancos.nucleo,
        &bancos.eventos,
        &verificador,
        PedidoValidarAcessoAparelho {
            access_token: at,
            prova_dpop_jwt: &jwt_sess,
            metodo_http: "GET",
            url_requisicao: url_req,
            agora_s: t,
        },
    )
    .await?;
    assert!(verificar_escopo_rota(&sess, "GET", "/api/v1/conversas", false).is_ok());
    assert!(verificar_escopo_rota(&sess, "POST", "/api/v1/leituras", false).is_ok());
    assert!(verificar_escopo_rota(&sess, "POST", "/api/v1/aparelhos/renovar", false).is_ok());
    assert!(verificar_escopo_rota(&sess, "POST", "/api/v1/aparelhos/sair", false).is_ok());
    assert!(verificar_escopo_rota(&sess, "DELETE", "/api/v1/push/inscricoes/pi_1", false).is_ok());
    assert_eq!(
        verificar_escopo_rota(&sess, "POST", "/api/v1/conversas", false)
            .err()
            .map(|e| e.status),
        Some(403)
    );
    assert_eq!(
        verificar_escopo_rota(&sess, "POST", "/api/v1/subir", true)
            .err()
            .map(|e| e.status),
        Some(403)
    );
    assert_eq!(
        validar_token_avisos(
            &bancos.nucleo,
            ap.tokens.avisos_token.como_str()?,
            "GET",
            "/api/v1/conversas",
            t,
        )
        .await
        .err()
        .map(|e| e.status),
        Some(403)
    );

    Ok(())
}

// =============================================================================
// 5. Desafios Nível 3 servidor-driven, lote A5, uso único (409/410), adulteração e bloqueios
// =============================================================================

#[tokio::test]
async fn nivel3_lote_uso_unico_adulteracao_expiracao_e_bloqueios() -> Res {
    let bancos = abrir_bancos_teste().await?;
    inserir_conta(
        &bancos.nucleo,
        "leo",
        "leo@exemplo.test",
        "administrador",
        "completo",
        "ativa",
    )
    .await?;
    inserir_conta(
        &bancos.nucleo,
        "susp",
        "susp@exemplo.test",
        "administrador",
        "completo",
        "suspensa",
    )
    .await?;
    inserir_conta(
        &bancos.nucleo,
        "apps",
        "apps@exemplo.test",
        "usuario",
        "so_apps",
        "ativa",
    )
    .await?;
    inserir_conta(
        &bancos.nucleo,
        "comum",
        "comum@exemplo.test",
        "usuario",
        "completo",
        "ativa",
    )
    .await?;

    let (ap_admin, _) = parear_aparelho_helper(
        &bancos,
        "leo",
        "Desk Admin",
        PlataformaCliente::DesktopLinux,
        EscopoAparelho::Admin,
        41,
        AGORA_BASE,
    )
    .await?;
    let (ap_op, _) = parear_aparelho_helper(
        &bancos,
        "leo",
        "Cel Operacao",
        PlataformaCliente::Ios,
        EscopoAparelho::Operacao,
        42,
        AGORA_BASE + 10,
    )
    .await?;

    let itens_lote = vec![
        ItemAcaoNivel3 {
            metodo: MetodoMutacaoHttp::Post,
            rota_canonica: "/api/v1/subir/lotes/77/aprovar".to_owned(),
            payload: serde_json::json!({ "b": 2, "a": "sha-abc123" }),
            resumo_humano: "Aprovar subida do lote 77".to_owned(),
        },
        ItemAcaoNivel3 {
            metodo: MetodoMutacaoHttp::Delete,
            rota_canonica: "/api/v1/apps/velho".to_owned(),
            payload: serde_json::json!({ "apagar_dados": true }),
            resumo_humano: "Remover app antigo".to_owned(),
        },
    ];

    // Bloqueios de conta suspensa, so_apps, usuário comum e aparelho operacao
    for (pessoa, ap_id, esperado_cod) in [
        ("susp", None, "conta_suspensa"),
        ("apps", None, "acesso_somente_apps"),
        ("comum", None, "nivel3_requer_admin"),
        ("leo", Some(ap_op.aparelho_id.clone()), "escopo_proibido"),
    ] {
        let err = criar_desafio_nivel3(
            &bancos.nucleo,
            &bancos.eventos,
            PedidoCriarDesafioNivel3 {
                pessoa: pessoa.to_owned(),
                aparelho_origem_id: ap_id,
                origem_http: "https://portal.exemplo.test".to_owned(),
                ip_prefixo: "203.0.113.0/24".to_owned(),
                acao_codigo: "lote_subida_a5".to_owned(),
                itens: itens_lote.clone(),
                exige_fator_forte: true,
                ttl_s: 120,
                agora_s: AGORA_BASE + 20,
            },
        )
        .await
        .err()
        .ok_or("deveria bloquear criação Nível 3")?;
        assert_eq!(err.status, 403);
        assert_eq!(err.codigo, esperado_cod);
    }

    // Criação válida + leitura servidor-driven (com anti-IDOR 404 para outra pessoa)
    let resumo = criar_desafio_nivel3(
        &bancos.nucleo,
        &bancos.eventos,
        PedidoCriarDesafioNivel3 {
            pessoa: "leo".to_owned(),
            aparelho_origem_id: Some(ap_admin.aparelho_id.clone()),
            origem_http: "https://portal.exemplo.test".to_owned(),
            ip_prefixo: "203.0.113.0/24".to_owned(),
            acao_codigo: "lote_subida_a5".to_owned(),
            itens: itens_lote.clone(),
            exige_fator_forte: true,
            ttl_s: 120,
            agora_s: AGORA_BASE + 30,
        },
    )
    .await?;
    assert_eq!(resumo.itens.len(), 2);

    let lido = ler_desafio_nivel3(
        &bancos.nucleo,
        "leo",
        Some(&ap_admin.aparelho_id),
        &resumo.desafio_id,
        AGORA_BASE + 35,
    )
    .await?;
    assert_eq!(lido.acao_hash_sha256, resumo.acao_hash_sha256);
    assert_eq!(
        ler_desafio_nivel3(
            &bancos.nucleo,
            "comum",
            None,
            &resumo.desafio_id,
            AGORA_BASE + 35
        )
        .await
        .err()
        .map(|e| e.status),
        Some(403)
    );

    let verificador = VerificadorNivel3Teste;
    let prova_passkey = ProvaFatorNivel3 {
        credencial_id: "pk-1".to_owned(),
        assinatura_ou_codigo: format!(
            "leo:{}:{}:passkey",
            resumo.desafio_id, resumo.acao_hash_sha256
        )
        .into_bytes(),
        verificacao_usuario_presente: true,
    };

    // TOTP recusado quando exige_fator_forte = true
    assert_eq!(
        confirmar_desafio_nivel3(
            &bancos.nucleo,
            &bancos.eventos,
            &verificador,
            PedidoConfirmarDesafioNivel3 {
                pessoa: "leo".to_owned(),
                aparelho_confirmador_id: Some(ap_admin.aparelho_id.clone()),
                desafio_id: resumo.desafio_id.clone(),
                acao_codigo: "lote_subida_a5".to_owned(),
                itens_executados: itens_lote.clone(),
                fator: FatorNivel3::Totp,
                prova: prova_passkey.clone(),
                agora_s: AGORA_BASE + 36,
            },
        )
        .await
        .err()
        .map(|e| e.codigo),
        Some("nivel3_totp_insuficiente".to_owned())
    );

    // Payload adulterado -> 409 nivel3_payload_adulterado
    let mut itens_adulterados = itens_lote.clone();
    itens_adulterados[0].payload = serde_json::json!({ "a": "sha-ADULTERADO", "b": 2 });
    assert_eq!(
        confirmar_desafio_nivel3(
            &bancos.nucleo,
            &bancos.eventos,
            &verificador,
            PedidoConfirmarDesafioNivel3 {
                pessoa: "leo".to_owned(),
                aparelho_confirmador_id: Some(ap_admin.aparelho_id.clone()),
                desafio_id: resumo.desafio_id.clone(),
                acao_codigo: "lote_subida_a5".to_owned(),
                itens_executados: itens_adulterados,
                fator: FatorNivel3::Passkey,
                prova: prova_passkey.clone(),
                agora_s: AGORA_BASE + 37,
            },
        )
        .await
        .err()
        .map(|e| (e.status, e.codigo)),
        Some((409, "nivel3_payload_adulterado".to_owned()))
    );

    // Mesmo payload com chaves JSON reordenadas (JSON canônico) -> confirmação uso único OK!
    let mut itens_reordenados = itens_lote.clone();
    itens_reordenados[0].payload = serde_json::json!({ "a": "sha-abc123", "b": 2 });
    let comp = confirmar_desafio_nivel3(
        &bancos.nucleo,
        &bancos.eventos,
        &verificador,
        PedidoConfirmarDesafioNivel3 {
            pessoa: "leo".to_owned(),
            aparelho_confirmador_id: Some(ap_admin.aparelho_id.clone()),
            desafio_id: resumo.desafio_id.clone(),
            acao_codigo: "lote_subida_a5".to_owned(),
            itens_executados: itens_reordenados,
            fator: FatorNivel3::Passkey,
            prova: prova_passkey.clone(),
            agora_s: AGORA_BASE + 38,
        },
    )
    .await?;
    assert_eq!(comp.acao_hash_sha256, resumo.acao_hash_sha256);

    // Reuso do desafio já consumido -> 409 nivel3_ja_consumido
    assert_eq!(
        confirmar_desafio_nivel3(
            &bancos.nucleo,
            &bancos.eventos,
            &verificador,
            PedidoConfirmarDesafioNivel3 {
                pessoa: "leo".to_owned(),
                aparelho_confirmador_id: Some(ap_admin.aparelho_id.clone()),
                desafio_id: resumo.desafio_id,
                acao_codigo: "lote_subida_a5".to_owned(),
                itens_executados: itens_lote.clone(),
                fator: FatorNivel3::Passkey,
                prova: prova_passkey,
                agora_s: AGORA_BASE + 39,
            },
        )
        .await
        .err()
        .map(|e| (e.status, e.codigo)),
        Some((409, "nivel3_ja_consumido".to_owned()))
    );

    // Expiração (> 120 s) -> 410 nivel3_expirado
    let d_exp = criar_desafio_nivel3(
        &bancos.nucleo,
        &bancos.eventos,
        PedidoCriarDesafioNivel3 {
            pessoa: "leo".to_owned(),
            aparelho_origem_id: Some(ap_admin.aparelho_id.clone()),
            origem_http: "https://portal.exemplo.test".to_owned(),
            ip_prefixo: "203.0.113.0/24".to_owned(),
            acao_codigo: "lote_subida_a5".to_owned(),
            itens: itens_lote.clone(),
            exige_fator_forte: true,
            ttl_s: 60,
            agora_s: AGORA_BASE + 100,
        },
    )
    .await?;
    assert_eq!(
        confirmar_desafio_nivel3(
            &bancos.nucleo,
            &bancos.eventos,
            &verificador,
            PedidoConfirmarDesafioNivel3 {
                pessoa: "leo".to_owned(),
                aparelho_confirmador_id: Some(ap_admin.aparelho_id),
                desafio_id: d_exp.desafio_id,
                acao_codigo: "lote_subida_a5".to_owned(),
                itens_executados: itens_lote,
                fator: FatorNivel3::Passkey,
                prova: ProvaFatorNivel3 {
                    credencial_id: "pk-1".to_owned(),
                    assinatura_ou_codigo: vec![],
                    verificacao_usuario_presente: true,
                },
                agora_s: AGORA_BASE + 161,
            },
        )
        .await
        .err()
        .map(|e| (e.status, e.codigo)),
        Some((410, "nivel3_expirado".to_owned()))
    );

    Ok(())
}

// =============================================================================
// 6. Delta g1:<n> + Paginação determinística + Guarda A4
// =============================================================================

#[tokio::test]
async fn delta_g1_paginacao_sem_perda_e_guarda_a4_estrita() -> Res {
    // Parser e monotonicidade do cursor g1:<n>
    assert_eq!(CursorDelta::parse_estrito("g1:0")?.seq(), 0);
    assert_eq!(CursorDelta::parse_estrito("g1:42")?.to_string(), "g1:42");
    for ruim in ["42", "g2:1", "g1:01", "g1:-5", "g1:", "g1:12a", " g1:1"] {
        assert!(
            CursorDelta::parse_estrito(ruim).is_err(),
            "cursor inválido: {ruim}"
        );
    }
    assert!(
        CursorDelta::novo(10)
            .avancar_monotonico(CursorDelta::novo(9))
            .is_err()
    );
    assert_eq!(
        CursorDelta::novo(10)
            .avancar_monotonico(CursorDelta::novo(10))?
            .seq(),
        10
    );

    // Rebaixamento unilateral de origem_entrada (nunca eleva)
    assert_eq!(
        rebaixar_origem_entrada(OrigemEntradaA4::App, OrigemEntradaA4::FilaOffline),
        OrigemEntradaA4::FilaOffline
    );
    assert_eq!(
        rebaixar_origem_entrada(OrigemEntradaA4::App, OrigemEntradaA4::Notificacao),
        OrigemEntradaA4::Notificacao
    );
    assert_eq!(
        rebaixar_origem_entrada(OrigemEntradaA4::Notificacao, OrigemEntradaA4::App),
        OrigemEntradaA4::Notificacao
    );
    assert_eq!(
        rebaixar_origem_entrada(OrigemEntradaA4::App, OrigemEntradaA4::App),
        OrigemEntradaA4::App
    );

    let bancos = abrir_bancos_teste().await?;
    inserir_conta(
        &bancos.nucleo,
        "leo",
        "leo@exemplo.test",
        "administrador",
        "completo",
        "ativa",
    )
    .await?;
    inserir_conta(
        &bancos.nucleo,
        "ana",
        "ana@exemplo.test",
        "usuario",
        "completo",
        "ativa",
    )
    .await?;

    // Intercala 7 eventos de `leo` e 3 eventos de `ana` em eventos_consumo
    let mut seqs_leo_esperadas = Vec::new();
    for seq in 1_i64..=10 {
        let dono = if seq % 3 == 0 { "ana" } else { "leo" };
        if dono == "leo" {
            seqs_leo_esperadas.push(u64::try_from(seq)?);
        }
        sqlx::query(
            "INSERT INTO eventos_consumo \
             (seq_global, evento_id, pessoa, nome, envelope_json, tamanho_bytes, criado_em) \
             VALUES (?, ?, ?, 'conversa.mensagem', '{\"ok\":true}', 11, ?)",
        )
        .bind(seq)
        .bind(seq)
        .bind(dono)
        .bind(AGORA_BASE + seq)
        .execute(&bancos.eventos)
        .await?;
    }

    // Paginação determinística com limite = 3 (sem perda, sem duplicação, sem vazar `ana`)
    let mut cursor = Some("g1:0".to_owned());
    let mut coletadas = Vec::new();
    let mut paginas = 0;
    loop {
        let resp = sincronizar_delta(
            &bancos.eventos,
            &bancos.nucleo,
            PedidoSincronizarDelta {
                pessoa: "leo",
                credencial_ref: "ap_cel_1",
                cursor_str: cursor.as_deref(),
                limite: 3,
                agora_s: AGORA_BASE + 100,
            },
        )
        .await?;
        assert_eq!(resp.modo, ModoDelta::Delta);
        for ev in &resp.eventos {
            coletadas.push(ev.seq_global);
        }
        paginas += 1;
        cursor = Some(resp.proximo_cursor.to_string());
        if !resp.tem_mais {
            break;
        }
    }
    assert_eq!(paginas, 3);
    assert_eq!(coletadas, seqs_leo_esperadas);

    // Cursor sem versão -> ressincronizar
    let r_inv = sincronizar_delta(
        &bancos.eventos,
        &bancos.nucleo,
        PedidoSincronizarDelta {
            pessoa: "leo",
            credencial_ref: "ap_cel_1",
            cursor_str: Some("5"),
            limite: 10,
            agora_s: AGORA_BASE + 100,
        },
    )
    .await?;
    assert_eq!(r_inv.modo, ModoDelta::Ressincronizar);
    assert_eq!(
        r_inv.motivo_ressincronizar,
        Some(MotivoRessincronizar::CursorInvalidoOuAusente)
    );

    // Cursor além da retenção de 7 dias -> ressincronizar
    let r_ret = sincronizar_delta(
        &bancos.eventos,
        &bancos.nucleo,
        PedidoSincronizarDelta {
            pessoa: "leo",
            credencial_ref: "ap_cel_1",
            cursor_str: Some("g1:1"),
            limite: 10,
            agora_s: AGORA_BASE + 8 * 86_400,
        },
    )
    .await?;
    assert_eq!(r_ret.modo, ModoDelta::Ressincronizar);
    assert_eq!(
        r_ret.motivo_ressincronizar,
        Some(MotivoRessincronizar::ForaDaRetencao)
    );

    // Guarda A4: rejeita cursor adiantado (> ultimo_seq_entregue = 10) -> 409
    assert_eq!(
        validar_guarda_a4(
            &bancos.nucleo,
            &bancos.eventos,
            PedidoGuardaA4 {
                pessoa: "leo",
                credencial_ref: "ap_cel_1",
                visto_ate_evento_id: "g1:99",
                origem_declarada: OrigemEntradaA4::App,
                contexto_servidor: OrigemEntradaA4::App,
                auxiliado_por_ditado: false,
                ator_humano_direto: true,
                aparelho_desbloqueado: true,
                exige_confirmacao_2_passos: true,
                evento_alvo_seq: 10,
                confirmado_na_tela: true,
                agora_s: AGORA_BASE + 110,
            },
        )
        .await
        .err()
        .map(|e| (e.status, e.codigo)),
        Some((409, "a4_cursor_adiantado".to_owned()))
    );

    // Guarda A4: tentativa de elevar `FilaOffline` declarando `App` -> rebaixada e recusada com 403
    assert_eq!(
        validar_guarda_a4(
            &bancos.nucleo,
            &bancos.eventos,
            PedidoGuardaA4 {
                pessoa: "leo",
                credencial_ref: "ap_cel_1",
                visto_ate_evento_id: "g1:10",
                origem_declarada: OrigemEntradaA4::App,
                contexto_servidor: OrigemEntradaA4::FilaOffline,
                auxiliado_por_ditado: false,
                ator_humano_direto: true,
                aparelho_desbloqueado: true,
                exige_confirmacao_2_passos: true,
                evento_alvo_seq: 10,
                confirmado_na_tela: true,
                agora_s: AGORA_BASE + 111,
            },
        )
        .await
        .err()
        .map(|e| (e.status, e.codigo)),
        Some((403, "a4_confirmacao_humana_exigida".to_owned()))
    );

    // Guarda A4: `App` + `auxiliado_por_ditado: true` revisado na tela com 4 condições -> OK!
    let dec_ok = validar_guarda_a4(
        &bancos.nucleo,
        &bancos.eventos,
        PedidoGuardaA4 {
            pessoa: "leo",
            credencial_ref: "ap_cel_1",
            visto_ate_evento_id: "g1:10",
            origem_declarada: OrigemEntradaA4::App,
            contexto_servidor: OrigemEntradaA4::App,
            auxiliado_por_ditado: true,
            ator_humano_direto: true,
            aparelho_desbloqueado: true,
            exige_confirmacao_2_passos: true,
            evento_alvo_seq: 10,
            confirmado_na_tela: true,
            agora_s: AGORA_BASE + 112,
        },
    )
    .await?;
    assert!(dec_ok.confirmacao_2_passos_aprovada);
    assert!(dec_ok.auxiliado_por_ditado);
    assert_eq!(dec_ok.origem_efetiva, OrigemEntradaA4::App);

    // Regressão de visto_ate_evento_id (g1:10 -> g1:7) -> 409 a4_cursor_regressivo
    assert_eq!(
        validar_guarda_a4(
            &bancos.nucleo,
            &bancos.eventos,
            PedidoGuardaA4 {
                pessoa: "leo",
                credencial_ref: "ap_cel_1",
                visto_ate_evento_id: "g1:7",
                origem_declarada: OrigemEntradaA4::App,
                contexto_servidor: OrigemEntradaA4::App,
                auxiliado_por_ditado: false,
                ator_humano_direto: true,
                aparelho_desbloqueado: true,
                exige_confirmacao_2_passos: false,
                evento_alvo_seq: 0,
                confirmado_na_tela: false,
                agora_s: AGORA_BASE + 113,
            },
        )
        .await
        .err()
        .map(|e| (e.status, e.codigo)),
        Some((409, "a4_cursor_regressivo".to_owned()))
    );

    // Avanço monotônico posterior após entrega de seq 20
    assert_eq!(
        registrar_entrega_a4(&bancos.nucleo, "leo", "ap_cel_1", 20, AGORA_BASE + 114).await?,
        20
    );
    assert_eq!(
        registrar_entrega_a4(&bancos.nucleo, "leo", "ap_cel_1", 15, AGORA_BASE + 115).await?,
        20
    );

    Ok(())
}

// =============================================================================
// 7. Uploads Retomáveis (<= 200 MiB), offset 409, SHA-256, Órfãos & HTTP Range 206/416
// =============================================================================

#[tokio::test]
async fn uploads_retomada_sha256_orfaos_e_range_206_etag_forte() -> Res {
    let bancos = abrir_bancos_teste().await?;
    inserir_conta(
        &bancos.nucleo,
        "leo",
        "leo@exemplo.test",
        "administrador",
        "completo",
        "ativa",
    )
    .await?;
    inserir_conta(
        &bancos.nucleo,
        "ana",
        "ana@exemplo.test",
        "usuario",
        "completo",
        "ativa",
    )
    .await?;

    let dir_staging = tempfile::tempdir()?;
    let armazem = ArmazemUploadDisco::novo(dir_staging.path())?;
    let cfg = ConfigUpload::default();

    // Teto > 200 MiB recusado com 413
    assert_eq!(
        criar_sessao_upload(
            &bancos.nucleo,
            &armazem,
            &cfg,
            PedidoCriarUpload {
                pessoa: "leo".to_owned(),
                aparelho_id: Some("ap_1".to_owned()),
                destino: DestinoUpload::Anexo,
                area_id: None,
                caminho_rel: None,
                nome: Some("grande.bin".to_owned()),
                mime: "application/octet-stream".to_owned(),
                tamanho_bytes: TETO_UPLOAD_PADRAO_BYTES + 1,
                sha256_cliente: None,
                politica_conflito: PoliticaConflitoUpload::Falhar,
                agora_s: AGORA_BASE,
            },
        )
        .await
        .err()
        .map(|e| (e.status, e.codigo)),
        Some((413, "upload_tamanho_excedido".to_owned()))
    );

    // Upload retomável em 2 chunks + conflito offset 409 + anti-IDOR 404 + SHA-256 integral
    let parte1 = b"cabecalho-de-midia-";
    let parte2 = b"corpo-completo-verificado-1234567890";
    let mut completo = Vec::new();
    completo.extend_from_slice(parte1);
    completo.extend_from_slice(parte2);
    let sha_completo = calcular_sha256_hex(&completo);

    let sess = criar_sessao_upload(
        &bancos.nucleo,
        &armazem,
        &cfg,
        PedidoCriarUpload {
            pessoa: "leo".to_owned(),
            aparelho_id: Some("ap_1".to_owned()),
            destino: DestinoUpload::Anexo,
            area_id: None,
            caminho_rel: None,
            nome: Some("doc.pdf".to_owned()),
            mime: "application/pdf".to_owned(),
            tamanho_bytes: u64::try_from(completo.len())?,
            sha256_cliente: Some(sha_completo.clone()),
            politica_conflito: PoliticaConflitoUpload::Falhar,
            agora_s: AGORA_BASE,
        },
    )
    .await?;

    let off1 = gravar_chunk_upload(
        &bancos.nucleo,
        &armazem,
        PedidoGravarChunkUpload {
            pessoa: "leo",
            aparelho_id: Some("ap_1"),
            upload_id: &sess.upload_id,
            offset_informado: 0,
            chunk: parte1,
            agora_s: AGORA_BASE + 1,
        },
    )
    .await?;
    assert_eq!(off1, u64::try_from(parte1.len())?);

    // Offset errado -> 409 upload_offset_conflito com offset_esperado
    let err_off = gravar_chunk_upload(
        &bancos.nucleo,
        &armazem,
        PedidoGravarChunkUpload {
            pessoa: "leo",
            aparelho_id: Some("ap_1"),
            upload_id: &sess.upload_id,
            offset_informado: 0,
            chunk: parte2,
            agora_s: AGORA_BASE + 2,
        },
    )
    .await
    .err()
    .ok_or("offset errado deve retornar 409")?;
    assert_eq!(err_off.status, 409);
    assert_eq!(err_off.codigo, "upload_offset_conflito");

    // Outra pessoa tentando gravar -> 404 sem oráculo
    assert_eq!(
        gravar_chunk_upload(
            &bancos.nucleo,
            &armazem,
            PedidoGravarChunkUpload {
                pessoa: "ana",
                aparelho_id: Some("ap_1"),
                upload_id: &sess.upload_id,
                offset_informado: off1,
                chunk: parte2,
                agora_s: AGORA_BASE + 3,
            },
        )
        .await
        .err()
        .map(|e| e.status),
        Some(404)
    );

    let off2 = gravar_chunk_upload(
        &bancos.nucleo,
        &armazem,
        PedidoGravarChunkUpload {
            pessoa: "leo",
            aparelho_id: Some("ap_1"),
            upload_id: &sess.upload_id,
            offset_informado: off1,
            chunk: parte2,
            agora_s: AGORA_BASE + 4,
        },
    )
    .await?;
    assert_eq!(off2, u64::try_from(completo.len())?);

    let concluido = concluir_upload(
        &bancos.nucleo,
        &armazem,
        "leo",
        Some("ap_1"),
        &sess.upload_id,
        Some(&sha_completo),
        AGORA_BASE + 5,
    )
    .await?;
    assert_eq!(concluido.sha256, sha_completo);
    assert_eq!(concluido.midia_id.len(), 32);
    assert_eq!(
        concluido.etag_forte,
        gerar_etag_forte_sha256(&sha_completo)?
    );

    // SHA-256 divergente cancela sessão e limpa staging
    let mem = ArmazemUploadMemoria::novo();
    let sess_ruim = criar_sessao_upload(
        &bancos.nucleo,
        &mem,
        &cfg,
        PedidoCriarUpload {
            pessoa: "leo".to_owned(),
            aparelho_id: None,
            destino: DestinoUpload::Drive,
            area_id: None,
            caminho_rel: None,
            nome: Some("corrompido.bin".to_owned()),
            mime: "application/octet-stream".to_owned(),
            tamanho_bytes: 4,
            sha256_cliente: Some("f".repeat(64)),
            politica_conflito: PoliticaConflitoUpload::Falhar,
            agora_s: AGORA_BASE + 10,
        },
    )
    .await?;
    gravar_chunk_upload(
        &bancos.nucleo,
        &mem,
        PedidoGravarChunkUpload {
            pessoa: "leo",
            aparelho_id: None,
            upload_id: &sess_ruim.upload_id,
            offset_informado: 0,
            chunk: b"1234",
            agora_s: AGORA_BASE + 11,
        },
    )
    .await?;
    assert_eq!(
        concluir_upload(
            &bancos.nucleo,
            &mem,
            "leo",
            None,
            &sess_ruim.upload_id,
            None,
            AGORA_BASE + 12
        )
        .await
        .err()
        .map(|e| (e.status, e.codigo)),
        Some((409, "upload_sha256_divergente".to_owned()))
    );
    assert!(
        !mem.contem(&sess_ruim.upload_id),
        "staging deve ser removido em SHA-256 divergente"
    );

    // Limpeza de órfãos expirados (> 24 h)
    let sess_orfao = criar_sessao_upload(
        &bancos.nucleo,
        &mem,
        &cfg,
        PedidoCriarUpload {
            pessoa: "leo".to_owned(),
            aparelho_id: None,
            destino: DestinoUpload::Ditado,
            area_id: None,
            caminho_rel: None,
            nome: Some("audio.ogg".to_owned()),
            mime: "audio/ogg".to_owned(),
            tamanho_bytes: 100,
            sha256_cliente: None,
            politica_conflito: PoliticaConflitoUpload::Falhar,
            agora_s: AGORA_BASE + 20,
        },
    )
    .await?;
    assert!(mem.contem(&sess_orfao.upload_id));
    let limpeza =
        limpar_uploads_orfaos_expirados(&bancos.nucleo, &mem, AGORA_BASE + 20 + 86_401).await?;
    assert_eq!(limpeza.expiradas_marcadas, 1);
    assert!(!mem.contem(&sess_orfao.upload_id));

    // HTTP Range 206 / 416 / ETag forte / If-Range / Anti-IDOR 404 (`CTM-31`)
    assert!(validar_etag_forte("W/\"abc\"").is_err());
    let r206 = avaliar_leitura_midia_com_range(
        &bancos.nucleo,
        "leo",
        &concluido.midia_id,
        Some("bytes=0-1"),
        Some(&concluido.etag_forte),
    )
    .await?;
    assert_eq!(
        r206,
        DecisaoRange::Parcial206 {
            inicio: 0,
            fim: 1,
            tamanho_total: concluido.tamanho_bytes,
            content_length: 2,
            content_range: format!("bytes 0-1/{}", concluido.tamanho_bytes),
            etag_forte: concluido.etag_forte.clone(),
        }
    );

    // If-Range com ETag fraco (W/) ou divergente cai para 200 Completo
    let r_weak = avaliar_requisicao_range(
        100,
        &concluido.etag_forte,
        Some("bytes=0-1"),
        Some(&format!("W/{}", concluido.etag_forte)),
    )?;
    assert_eq!(r_weak.status_http(), 200);

    // Multi-range e fora da faixa -> 416 com Content-Range: bytes */<N>
    let r_multi =
        avaliar_requisicao_range(100, &concluido.etag_forte, Some("bytes=0-1, 4-5"), None)?;
    assert_eq!(
        r_multi,
        DecisaoRange::NaoSatisfazivel416 {
            content_range: "bytes */100".to_owned(),
        }
    );
    let r_fora = avaliar_requisicao_range(100, &concluido.etag_forte, Some("bytes=100-120"), None)?;
    assert_eq!(r_fora.status_http(), 416);

    // Anti-IDOR: `ana` pedindo mídia de `leo` com Range: bytes=0-1 recebe 404 sem oráculo (nunca 206/416)
    assert_eq!(
        avaliar_leitura_midia_com_range(
            &bancos.nucleo,
            "ana",
            &concluido.midia_id,
            Some("bytes=0-1"),
            None,
        )
        .await
        .err()
        .map(|e| e.status),
        Some(404)
    );

    Ok(())
}

// =============================================================================
// 8. Push Estritamente Neutro, Supressão, Dedup, 410 Gone, Backoff e Espelho de Leitura
// =============================================================================

#[tokio::test]
async fn push_neutro_897_supressao_410_backoff_e_leitura_espelhada() -> Res {
    let bancos = abrir_bancos_teste().await?;
    inserir_conta(
        &bancos.nucleo,
        "leo",
        "leo@exemplo.test",
        "administrador",
        "completo",
        "ativa",
    )
    .await?;
    inserir_conta(
        &bancos.nucleo,
        "ana",
        "ana@exemplo.test",
        "usuario",
        "completo",
        "ativa",
    )
    .await?;

    let cofre = Arc::new(Cofre::novo(CHAVE_COFRE_TESTE));
    let buffer_graca = BufferGracaRefresh::novo(Arc::clone(&cofre))?;

    // 8A. Testes negativos da regra inviolável
    assert!(RefOpacaPush::parse_estrito("Leo aprovou R$ 5000").is_err());
    for payload_vazando in [
        r#"{"ref":"0123456789abcdef0123456789abcdef","cat":"duvida","n":1,"title":"Segredo"}"#,
        r#"{"ref":"0123456789abcdef0123456789abcdef","cat":"duvida","n":1,"body":"Valor R$ 100"}"#,
        r#"{"aps":{"alert":"Texto proibido","content-available":1},"ref":"0123456789abcdef0123456789abcdef","cat":"aviso","n":1}"#,
        r#"{"notification":{"title":"Oi"},"data":{"ref":"0123456789abcdef0123456789abcdef","cat":"aviso","n":"1"}}"#,
        r#"{"ref":"0123456789abcdef0123456789abcdef","cat":"aviso","n":1,"pessoa":"leo"}"#,
    ] {
        let err = validar_json_push_estritamente_neutro(payload_vazando)
            .err()
            .ok_or("payload com texto sensível deve ser bloqueado por #897")?;
        assert_eq!(err.codigo, "push_payload_proibido");
        assert_eq!(err.regra.as_deref(), Some("#897"));
    }

    // Pareia 2 aparelhos de `leo` (iOS APNs + Android FCM)
    let (ios, _) = parear_aparelho_helper(
        &bancos,
        "leo",
        "iPhone Leo",
        PlataformaCliente::Ios,
        EscopoAparelho::Operacao,
        61,
        AGORA_BASE,
    )
    .await?;
    let (and, _) = parear_aparelho_helper(
        &bancos,
        "leo",
        "Pixel Leo",
        PlataformaCliente::Android,
        EscopoAparelho::Operacao,
        62,
        AGORA_BASE + 5,
    )
    .await?;

    let insc_ios = registrar_inscricao_push(
        &bancos.nucleo,
        &cofre,
        PedidoRegistrarInscricaoPush {
            pessoa: "leo",
            aparelho_id: Some(&ios.aparelho_id),
            sessao_web_hash: None,
            canal: CanalPush::Apns,
            destino_claro: "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f01",
            topico_app: "com.nucleo.app",
            agora_s: AGORA_BASE + 10,
        },
    )
    .await?;
    let insc_and = registrar_inscricao_push(
        &bancos.nucleo,
        &cofre,
        PedidoRegistrarInscricaoPush {
            pessoa: "leo",
            aparelho_id: Some(&and.aparelho_id),
            sessao_web_hash: None,
            canal: CanalPush::Fcm,
            destino_claro: "fcm-reg-token-android-002",
            topico_app: "com.nucleo.app",
            agora_s: AGORA_BASE + 11,
        },
    )
    .await?;

    // Registra aviso sensível no servidor e obtém PayloadPushNeutro estritamente neutro
    let payload = registrar_aviso_push(
        &bancos.nucleo,
        PedidoRegistrarAvisoPush {
            pessoa: "leo".to_owned(),
            categoria: CategoriaPush::Duvida,
            recurso_tipo: "duvida".to_owned(),
            recurso_id: "duv-77".to_owned(),
            seq_evento: 42,
            contador_pendentes: 3,
            titulo_curto: "Aprovar transferência confidencial".to_owned(),
            resumo_seguro: "Cliente Alpha aguarda ok de R$ 99.000".to_owned(),
            rota_relativa: "/duvidas/duv-77".to_owned(),
            ttl_s: 3600,
            agora_s: AGORA_BASE + 20,
        },
    )
    .await?;

    // Confere detalhe via GET /api/v1/avisos/{ref} (dono, token avisos:ler e anti-IDOR 404)
    let det_dono = buscar_aviso_por_ref(
        &bancos.nucleo,
        "leo",
        payload.ref_opaca().como_str(),
        AGORA_BASE + 21,
    )
    .await?;
    assert_eq!(det_dono.titulo_curto, "Aprovar transferência confidencial");
    let det_nse = buscar_aviso_com_token_avisos(
        &bancos.nucleo,
        ios.tokens.avisos_token.como_str()?,
        payload.ref_opaca().como_str(),
        AGORA_BASE + 21,
    )
    .await?;
    assert_eq!(det_nse.rota_relativa, "/duvidas/duv-77");
    assert_eq!(
        buscar_aviso_por_ref(
            &bancos.nucleo,
            "ana",
            payload.ref_opaca().como_str(),
            AGORA_BASE + 21
        )
        .await
        .err()
        .map(|e| e.status),
        Some(404)
    );

    // 8B. Supressão por foco ativo (dentro dos 15 s -> adiar 30 s)
    registrar_foco_ativo(
        &bancos.nucleo,
        "leo",
        &ios.aparelho_id,
        "duvida",
        "duv-77",
        AGORA_BASE + 25,
    )
    .await?;
    let enviador_foco = EnviadorPushTeste::novo(vec![]);
    let rel_foco = enviar_push_neutro(
        &bancos.nucleo,
        &bancos.eventos,
        &cofre,
        &enviador_foco,
        PedidoRoteamentoPush {
            pessoa: "leo",
            payload: payload.clone(),
            recurso_tipo: "duvida",
            recurso_id: "duv-77",
            chave_dedup: "duv-77:1",
            collapse_id: None,
            excluir_aparelho_id: None,
            deslocamento_fuso_min: 0,
            agora_s: AGORA_BASE + 35,
        },
    )
    .await?;
    assert_eq!(
        rel_foco.suprimido_global,
        Some(MotivoSupressaoPush::FocoAtivo)
    );
    assert_eq!(rel_foco.adiar_s, Some(30));
    assert!(enviador_foco.capturados().is_empty());

    // 8C. Supressão por horário de silêncio / DND virando a meia-noite (22:00..07:00)
    assert!(esta_em_horario_silencio(
        23 * 60,
        Some(22 * 60),
        Some(7 * 60)
    ));
    assert!(esta_em_horario_silencio(
        3 * 60,
        Some(22 * 60),
        Some(7 * 60)
    ));
    assert!(!esta_em_horario_silencio(
        12 * 60,
        Some(22 * 60),
        Some(7 * 60)
    ));

    let t_meia_noite = (AGORA_BASE / 86_400) * 86_400 + 86_400 + 3600; // 01:00 UTC
    salvar_preferencias_push(
        &bancos.nucleo,
        "leo",
        &PreferenciasPush {
            silencio_inicio_min: Some(22 * 60),
            silencio_fim_min: Some(7 * 60),
            ..PreferenciasPush::default()
        },
        t_meia_noite,
    )
    .await?;
    let rel_dnd = enviar_push_neutro(
        &bancos.nucleo,
        &bancos.eventos,
        &cofre,
        &enviador_foco,
        PedidoRoteamentoPush {
            pessoa: "leo",
            payload: payload.clone(),
            recurso_tipo: "duvida",
            recurso_id: "duv-77",
            chave_dedup: "duv-77:dnd",
            collapse_id: None,
            excluir_aparelho_id: None,
            deslocamento_fuso_min: 0,
            agora_s: t_meia_noite,
        },
    )
    .await?;
    assert_eq!(
        rel_dnd.suprimido_global,
        Some(MotivoSupressaoPush::HorarioSilencio)
    );

    // Desliga DND para testar entrega real, dedup, 410 Gone e backoff
    salvar_preferencias_push(
        &bancos.nucleo,
        "leo",
        &PreferenciasPush::default(),
        AGORA_BASE + 50,
    )
    .await?;

    // 8D. Envio real para APNs (200) e FCM (410 Gone -> quarentena automática!)
    // As respostas saem na ordem do envio, da inscrição mais recente para a mais antiga
    // : primeiro a FCM (registrada em +11), depois a APNs (+10).
    let enviador_envio = EnviadorPushTeste::novo(vec![
        ResultadoEnvioPush::InscricaoInvalida410 {
            codigo_http: 410,
            motivo: "UNREGISTERED".to_owned(),
        },
        ResultadoEnvioPush::Enviado { codigo_http: 200 },
    ]);
    let rel_env = enviar_push_neutro(
        &bancos.nucleo,
        &bancos.eventos,
        &cofre,
        &enviador_envio,
        PedidoRoteamentoPush {
            pessoa: "leo",
            payload: payload.clone(),
            recurso_tipo: "duvida",
            recurso_id: "duv-77",
            chave_dedup: "duv-77:envio-1",
            collapse_id: None,
            excluir_aparelho_id: None,
            deslocamento_fuso_min: 0,
            agora_s: AGORA_BASE + 60,
        },
    )
    .await?;
    assert_eq!(rel_env.enviados, 1);
    assert_eq!(rel_env.removidos_410, 1);

    // Prova que NENHUM texto sensível saiu em qualquer envelope capturado
    let neutro_puro =
        PayloadPushNeutro::novo(payload.ref_opaca().clone(), CategoriaPush::Duvida, 3)
            .serializar_json_neutro()?;
    assert_eq!(
        neutro_puro,
        format!(
            r#"{{"ref":"{}","cat":"duvida","n":3}}"#,
            payload.ref_opaca().como_str()
        )
    );
    let caps = enviador_envio.capturados();
    assert_eq!(caps.len(), 2);
    // O envio vai da inscrição mais recente para a mais antiga: a ordem não é
    // contrato, cada canal é achado pelo nome.
    let Some(cap_ios) = caps.iter().find(|c| c.canal == CanalPush::Apns) else {
        return Err("sem captura do APNs".into());
    };
    assert_eq!(
        cap_ios.destino,
        "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f01"
    );
    let Some(cap_and) = caps.iter().find(|c| c.canal == CanalPush::Fcm) else {
        return Err("sem captura do FCM".into());
    };
    assert_eq!(cap_and.destino, "fcm-reg-token-android-002");
    for cap in &caps {
        validar_json_push_estritamente_neutro(&cap.json_enviado)?;
        assert!(!cap.json_enviado.contains("confidencial"));
        assert!(!cap.json_enviado.contains("Alpha"));
        assert!(!cap.json_enviado.contains("99.000"));
        assert!(!cap.json_enviado.contains("leo"));
        assert!(cap.json_enviado.contains(payload.ref_opaca().como_str()));
    }

    // Inscrição Android que devolveu 410 foi desativada e colocada em quarentena
    let ativa_and: i64 = sqlx::query("SELECT ativa FROM push_inscricoes WHERE id = ?")
        .bind(&insc_and)
        .fetch_one(&bancos.nucleo)
        .await?
        .try_get("ativa")?;
    assert_eq!(ativa_and, 0);

    // 8E. Deduplicação bloqueia reenvio idêntico para iOS
    let rel_dup = enviar_push_neutro(
        &bancos.nucleo,
        &bancos.eventos,
        &cofre,
        &enviador_envio,
        PedidoRoteamentoPush {
            pessoa: "leo",
            payload: payload.clone(),
            recurso_tipo: "duvida",
            recurso_id: "duv-77",
            chave_dedup: "duv-77:envio-1",
            collapse_id: None,
            excluir_aparelho_id: None,
            deslocamento_fuso_min: 0,
            agora_s: AGORA_BASE + 65,
        },
    )
    .await?;
    assert_eq!(rel_dup.ignorados_dedup, 1);
    assert_eq!(rel_dup.enviados, 0);

    // 8F. Falha temporária (503) aplica backoff e permite retry depois do backoff sem perder por dedup
    let enviador_503 = EnviadorPushTeste::novo(vec![
        ResultadoEnvioPush::FalhaTemporaria {
            codigo_http: 503,
            retry_after_s: Some(45),
        },
        ResultadoEnvioPush::Enviado { codigo_http: 200 },
    ]);
    let rel_503 = enviar_push_neutro(
        &bancos.nucleo,
        &bancos.eventos,
        &cofre,
        &enviador_503,
        PedidoRoteamentoPush {
            pessoa: "leo",
            payload: payload.clone(),
            recurso_tipo: "duvida",
            recurso_id: "duv-77",
            chave_dedup: "duv-77:retry-503",
            collapse_id: None,
            excluir_aparelho_id: None,
            deslocamento_fuso_min: 0,
            agora_s: AGORA_BASE + 70,
        },
    )
    .await?;
    assert_eq!(rel_503.falhas_temporarias, 1);

    // Durante backoff (t + 10 s < 45 s) -> ignorado por backoff
    let rel_bo = enviar_push_neutro(
        &bancos.nucleo,
        &bancos.eventos,
        &cofre,
        &enviador_503,
        PedidoRoteamentoPush {
            pessoa: "leo",
            payload: payload.clone(),
            recurso_tipo: "duvida",
            recurso_id: "duv-77",
            chave_dedup: "duv-77:retry-503",
            collapse_id: None,
            excluir_aparelho_id: None,
            deslocamento_fuso_min: 0,
            agora_s: AGORA_BASE + 80,
        },
    )
    .await?;
    assert_eq!(rel_bo.ignorados_backoff_ou_quarentena, 1);

    // Após backoff (t + 46 s) -> mesma chave_dedup consegue reenviar e entrega!
    let rel_ok = enviar_push_neutro(
        &bancos.nucleo,
        &bancos.eventos,
        &cofre,
        &enviador_503,
        PedidoRoteamentoPush {
            pessoa: "leo",
            payload,
            recurso_tipo: "duvida",
            recurso_id: "duv-77",
            chave_dedup: "duv-77:retry-503",
            collapse_id: None,
            excluir_aparelho_id: None,
            deslocamento_fuso_min: 0,
            agora_s: AGORA_BASE + 120,
        },
    )
    .await?;
    assert_eq!(rel_ok.enviados, 1);

    // 8G. Espelhamento silencioso de leitura (exclui aparelho de origem, envia aos demais)
    let enviador_leitura =
        EnviadorPushTeste::novo(vec![ResultadoEnvioPush::Enviado { codigo_http: 200 }]);
    let (seq_lido, rel_leit) = marcar_leitura_e_espelhar(
        &bancos.nucleo,
        &bancos.eventos,
        &cofre,
        &enviador_leitura,
        PedidoMarcarLeituraEspelhar {
            pessoa: "leo",
            aparelho_origem_id: Some(&and.aparelho_id),
            recurso_tipo: "duvida",
            recurso_id: "duv-77",
            lido_ate_seq: 42,
            pendentes_restantes: 0,
            agora_s: AGORA_BASE + 130,
        },
    )
    .await?;
    assert_eq!(seq_lido, 42);
    assert_eq!(rel_leit.enviados, 1);
    let cap_l = enviador_leitura.capturados();
    assert_eq!(cap_l.len(), 1);
    let collapse_esperado = derivar_collapse_id_opaco("leo", "duvida", "duv-77");
    assert_eq!(
        cap_l[0].collapse_id.as_deref(),
        Some(collapse_esperado.as_str())
    );
    assert_eq!(collapse_esperado.len(), 32);
    assert!(!collapse_esperado.contains("duvida"));
    assert!(!collapse_esperado.contains("duv-77"));
    assert!(cap_l[0].json_enviado.contains("\"cat\":\"leitura\""));
    assert!(cap_l[0].json_enviado.contains("\"content-available\":1"));
    assert!(!cap_l[0].json_enviado.contains("\"mutable-content\""));

    // Regressão em marcar_leitura mantém o maior seq (42)
    let (seq_monotonico, _) = marcar_leitura_e_espelhar(
        &bancos.nucleo,
        &bancos.eventos,
        &cofre,
        &enviador_leitura,
        PedidoMarcarLeituraEspelhar {
            pessoa: "leo",
            aparelho_origem_id: Some(&ios.aparelho_id),
            recurso_tipo: "duvida",
            recurso_id: "duv-77",
            lido_ate_seq: 10,
            pendentes_restantes: 0,
            agora_s: AGORA_BASE + 131,
        },
    )
    .await?;
    assert_eq!(seq_monotonico, 42);

    // Revogar iPhone desativa sua inscrição de push e bloqueia seu token avisos:ler
    revogar_aparelho(
        &bancos.nucleo,
        &bancos.eventos,
        &buffer_graca,
        "leo",
        &ios.aparelho_id,
        "revogado_pelo_usuario",
        AGORA_BASE + 140,
    )
    .await?;
    let ativa_ios: i64 = sqlx::query("SELECT ativa FROM push_inscricoes WHERE id = ?")
        .bind(&insc_ios)
        .fetch_one(&bancos.nucleo)
        .await?
        .try_get("ativa")?;
    assert_eq!(ativa_ios, 0);

    Ok(())
}

// =============================================================================
// 9..18. Testes negativos dedicados da Rodada R2 (`M1-01`..`M1-10`)
// =============================================================================

#[tokio::test]
async fn m1_01_dpop_iat_overflow_i64_min_e_replay_borda_t_mais_120() -> Res {
    let bancos = abrir_bancos_teste().await?;
    inserir_conta(
        &bancos.nucleo,
        "leo",
        "leo@exemplo.test",
        "administrador",
        "completo",
        "ativa",
    )
    .await?;

    let (ap, chave_ap) = parear_aparelho_helper(
        &bancos,
        "leo",
        "Cel M1-01",
        PlataformaCliente::Ios,
        EscopoAparelho::Operacao,
        91,
        AGORA_BASE,
    )
    .await?;
    let verificador = VerificadorHmacTeste;
    let at = ap.tokens.access_token.como_str()?;
    let ath_ok = calcular_sha256_b64url(at.as_bytes());
    let jwk_ok = serde_json::json!({ "kty": "OKP", "crv": "Ed25519", "x": chave_ap });
    let htu = "https://portal.exemplo.test/api/v1/conversas";
    let t = AGORA_BASE + 500;

    // 1. iat = i64::MIN e iat = i64::MIN.wrapping_add(t): nunca panica em debug nem contorna em release!
    for (idx, iat_malicioso) in [i64::MIN, i64::MIN.wrapping_add(t), i64::MAX]
        .into_iter()
        .enumerate()
    {
        let jwt = VerificadorHmacTeste::construir_dpop_jwt(
            &chave_ap,
            jwk_ok.clone(),
            &format!("jti-overflow-{idx}"),
            "GET",
            htu,
            iat_malicioso,
            Some(&ath_ok),
        )?;
        let ctx = ContextoDpop {
            aparelho_id: &ap.aparelho_id,
            algoritmo_registrado: AlgoritmoChaveAparelho::Ed25519,
            chave_publica_registrada: &chave_ap,
            metodo_esperado: "GET",
            url_esperada: htu,
            token_vinculado: Some(at),
            agora_s: t,
        };
        let err = verificar_dpop(&bancos.nucleo, None, None, &jwt, &verificador, &ctx)
            .await
            .err()
            .ok_or("iat extremo deve ser recusado sem panic nem bypass")?;
        assert_eq!(err.status, 401);
        assert_eq!(err.codigo, "dpop_iat_fora_da_janela");
    }

    // 2. Prova com iat = t + 60 aceita em t e reapresentada exatamente em t + 120 -> bloqueada como replay!
    let jwt_borda = VerificadorHmacTeste::construir_dpop_jwt(
        &chave_ap,
        jwk_ok,
        "jti-borda-t120",
        "GET",
        htu,
        t + 60,
        Some(&ath_ok),
    )?;
    let ctx_t0 = ContextoDpop {
        aparelho_id: &ap.aparelho_id,
        algoritmo_registrado: AlgoritmoChaveAparelho::Ed25519,
        chave_publica_registrada: &chave_ap,
        metodo_esperado: "GET",
        url_esperada: htu,
        token_vinculado: Some(at),
        agora_s: t,
    };
    verificar_dpop(
        &bancos.nucleo,
        None,
        None,
        &jwt_borda,
        &verificador,
        &ctx_t0,
    )
    .await?;

    let ctx_t120 = ContextoDpop {
        agora_s: t + 120,
        ..ctx_t0
    };
    let err_replay = verificar_dpop(
        &bancos.nucleo,
        Some(&bancos.eventos),
        Some("leo"),
        &jwt_borda,
        &verificador,
        &ctx_t120,
    )
    .await
    .err()
    .ok_or("replay na borda t+120 com iat=t+60 deve falhar")?;
    assert_eq!(err_replay.status, 401);
    assert_eq!(err_replay.codigo, "dpop_replay");

    Ok(())
}

#[tokio::test]
async fn m1_02_revogacao_epoca_global_avisos_bilhetes_foco_e_graca_b1_b2() -> Res {
    let bancos = abrir_bancos_teste().await?;
    inserir_conta(
        &bancos.nucleo,
        "leo",
        "leo@exemplo.test",
        "administrador",
        "completo",
        "ativa",
    )
    .await?;

    let cofre = Arc::new(Cofre::novo(CHAVE_COFRE_TESTE));
    let buffer_graca = BufferGracaRefresh::novo(Arc::clone(&cofre))?;
    let verificador = VerificadorHmacTeste;
    let url_renovar = "https://portal.exemplo.test/api/v1/aparelhos/renovar";

    let (ap1, chave1) = parear_aparelho_helper(
        &bancos,
        "leo",
        "Cel M1-02 A",
        PlataformaCliente::Ios,
        EscopoAparelho::Operacao,
        92,
        AGORA_BASE,
    )
    .await?;
    let jwk1 = serde_json::json!({ "kty": "OKP", "crv": "Ed25519", "x": chave1 });

    // 1. Rotação com `rotacionar_avisos_token = true` + Graça B1 (RAM) devolve o mesmo `avisos_token`
    let rt1 = ap1.tokens.refresh_token.como_str()?.to_owned();
    let t_rot = AGORA_BASE + 100;
    let dpop1 = VerificadorHmacTeste::construir_dpop_jwt(
        &chave1,
        jwk1.clone(),
        "jti-m102-1",
        "POST",
        url_renovar,
        t_rot,
        Some(&calcular_sha256_b64url(rt1.as_bytes())),
    )?;
    let rot1 = renovar_sessao(
        &bancos.nucleo,
        &bancos.eventos,
        &buffer_graca,
        &verificador,
        PedidoRenovacaoSessao {
            refresh_token: &rt1,
            prova_dpop_jwt: &dpop1,
            url_renovacao: url_renovar,
            rotacionar_avisos_token: true,
            agora_s: t_rot,
        },
    )
    .await?;
    let av_rot1 = rot1
        .avisos_token
        .as_ref()
        .ok_or("rotação com rotacionar_avisos_token=true deve emitir avisos_token")?
        .como_str()?
        .to_owned();
    let at_rot1 = rot1.access_token.como_str()?.to_owned();

    // B1 (dentro de 30 s, RAM cheia): devolve o MESMO avisos_token rotacionado (não None!)
    let dpop_b1 = VerificadorHmacTeste::construir_dpop_jwt(
        &chave1,
        jwk1.clone(),
        "jti-m102-b1",
        "POST",
        url_renovar,
        t_rot + 5,
        Some(&calcular_sha256_b64url(rt1.as_bytes())),
    )?;
    let b1 = renovar_sessao(
        &bancos.nucleo,
        &bancos.eventos,
        &buffer_graca,
        &verificador,
        PedidoRenovacaoSessao {
            refresh_token: &rt1,
            prova_dpop_jwt: &dpop_b1,
            url_renovacao: url_renovar,
            rotacionar_avisos_token: true,
            agora_s: t_rot + 5,
        },
    )
    .await?;
    assert!(b1.reutilizou_janela_graca);
    assert_eq!(
        b1.avisos_token.as_ref().and_then(|s| s.como_str().ok()),
        Some(av_rot1.as_str())
    );

    // 2. B2 (pós-reinício dentro de 30 s): revoga `at_rot1` órfão e reemite novo `avisos_token`
    buffer_graca.limpar_tudo().await;
    let dpop_b2 = VerificadorHmacTeste::construir_dpop_jwt(
        &chave1,
        jwk1.clone(),
        "jti-m102-b2",
        "POST",
        url_renovar,
        t_rot + 10,
        Some(&calcular_sha256_b64url(rt1.as_bytes())),
    )?;
    let b2 = renovar_sessao(
        &bancos.nucleo,
        &bancos.eventos,
        &buffer_graca,
        &verificador,
        PedidoRenovacaoSessao {
            refresh_token: &rt1,
            prova_dpop_jwt: &dpop_b2,
            url_renovacao: url_renovar,
            rotacionar_avisos_token: false,
            agora_s: t_rot + 10,
        },
    )
    .await?;
    assert!(b2.reutilizou_janela_graca);
    let av_b2 = b2
        .avisos_token
        .as_ref()
        .ok_or("B2 deve reemitir avisos_token quando rotação original rotacionou avisos")?
        .como_str()?
        .to_owned();
    assert_ne!(av_b2, av_rot1);
    // Novo avisos_token funciona
    validar_token_avisos(
        &bancos.nucleo,
        &av_b2,
        "GET",
        "/api/v1/avisos/0123456789abcdef0123456789abcdef",
        t_rot + 11,
    )
    .await?;
    // Access token órfão `at_rot1` foi revogado em B2!
    let url_api = "https://portal.exemplo.test/api/v1/conversas";
    let dpop_orfao = VerificadorHmacTeste::construir_dpop_jwt(
        &chave1,
        jwk1,
        "jti-m102-orfao",
        "GET",
        url_api,
        t_rot + 12,
        Some(&calcular_sha256_b64url(at_rot1.as_bytes())),
    )?;
    let err_orfao = validar_acesso_aparelho(
        &bancos.nucleo,
        &bancos.eventos,
        &verificador,
        PedidoValidarAcessoAparelho {
            access_token: &at_rot1,
            prova_dpop_jwt: &dpop_orfao,
            metodo_http: "GET",
            url_requisicao: url_api,
            agora_s: t_rot + 12,
        },
    )
    .await
    .err()
    .ok_or("access_token órfão de B2 deve estar revogado")?;
    assert_eq!(err_orfao.status, 401);

    // 3. `revogar_aparelho` invalida `bilhetes_app` pendentes e apaga `push_foco_ativo`
    let bilhete_hash = "b".repeat(64);
    sqlx::query(
        "INSERT INTO bilhetes_app \
         (bilhete_hash, tipo_alvo, alvo_slug, host_exato_destino, caminho_relativo, \
          pessoa, origem_tipo, sessao_origem_ref, versao_seguranca, epoca_aparelhos, \
          epoca_seguranca_global, criado_em, expira_em) \
         VALUES (?, 'app', 'painel', 'painel.exemplo.test', '/', 'leo', 'aparelho', ?, 1, 1, 1, ?, ?)",
    )
    .bind(&bilhete_hash)
    .bind(&ap1.aparelho_id)
    .bind(t_rot + 12)
    .bind(t_rot + 72)
    .execute(&bancos.nucleo)
    .await?;

    registrar_foco_ativo(
        &bancos.nucleo,
        "leo",
        &ap1.aparelho_id,
        "duvida",
        "duv-m102",
        t_rot + 12,
    )
    .await?;

    revogar_aparelho(
        &bancos.nucleo,
        &bancos.eventos,
        &buffer_graca,
        "leo",
        &ap1.aparelho_id,
        "teste_m102",
        t_rot + 15,
    )
    .await?;

    let bilhete_rev: Option<i64> =
        sqlx::query("SELECT revogado_em FROM bilhetes_app WHERE bilhete_hash = ?")
            .bind(&bilhete_hash)
            .fetch_one(&bancos.nucleo)
            .await?
            .try_get("revogado_em")?;
    assert!(
        bilhete_rev.is_some(),
        "bilhete_app pendente deve ser revogado junto do aparelho"
    );
    let foco_restante: i64 =
        sqlx::query("SELECT COUNT(*) AS n FROM push_foco_ativo WHERE aparelho_id = ?")
            .bind(&ap1.aparelho_id)
            .fetch_one(&bancos.nucleo)
            .await?
            .try_get("n")?;
    assert_eq!(
        foco_restante, 0,
        "push_foco_ativo deve ser removido na revogação"
    );

    // 4. Bump de `auth_instalacao_estado.epoca_seguranca_global` invalida `validar_token_avisos`
    let (ap2, _) = parear_aparelho_helper(
        &bancos,
        "leo",
        "Cel M1-02 B",
        PlataformaCliente::Android,
        EscopoAparelho::Operacao,
        93,
        t_rot + 20,
    )
    .await?;
    sqlx::query(
        "INSERT INTO auth_instalacao_estado (id, epoca_seguranca_global, atualizado_em) \
         VALUES (1, 2, ?) \
         ON CONFLICT(id) DO UPDATE \
            SET epoca_seguranca_global = epoca_seguranca_global + 1, \
                atualizado_em = excluded.atualizado_em",
    )
    .bind(t_rot + 25)
    .execute(&bancos.nucleo)
    .await?;
    let err_ep = validar_token_avisos(
        &bancos.nucleo,
        ap2.tokens.avisos_token.como_str()?,
        "GET",
        "/api/v1/avisos/0123456789abcdef0123456789abcdef",
        t_rot + 26,
    )
    .await
    .err()
    .ok_or("bump de epoca_seguranca_global deve invalidar avisos:ler")?;
    assert_eq!(err_ep.status, 401);
    assert_eq!(err_ep.codigo, CODIGO_APARELHO_REVOGADO);

    Ok(())
}

#[tokio::test]
async fn m1_03_escopo_leitura_rotas_cm8_cm13_e_bloqueio_path_traversal_delete() -> Res {
    let bancos = abrir_bancos_teste().await?;
    inserir_conta(
        &bancos.nucleo,
        "leo",
        "leo@exemplo.test",
        "administrador",
        "completo",
        "ativa",
    )
    .await?;
    let (ap, chave) = parear_aparelho_helper(
        &bancos,
        "leo",
        "Leitura CM-8",
        PlataformaCliente::Android,
        EscopoAparelho::Leitura,
        94,
        AGORA_BASE,
    )
    .await?;
    let at = ap.tokens.access_token.como_str()?;
    let jwk = serde_json::json!({ "kty": "OKP", "crv": "Ed25519", "x": chave });
    let jwt = VerificadorHmacTeste::construir_dpop_jwt(
        &chave,
        jwk,
        "jti-m103-1",
        "GET",
        "https://portal.exemplo.test/api/v1/conversas",
        AGORA_BASE + 10,
        Some(&calcular_sha256_b64url(at.as_bytes())),
    )?;
    let sess = validar_acesso_aparelho(
        &bancos.nucleo,
        &bancos.eventos,
        &VerificadorHmacTeste,
        PedidoValidarAcessoAparelho {
            access_token: at,
            prova_dpop_jwt: &jwt,
            metodo_http: "GET",
            url_requisicao: "https://portal.exemplo.test/api/v1/conversas",
            agora_s: AGORA_BASE + 10,
        },
    )
    .await?;

    for (metodo, rota) in [
        ("POST", "/api/v1/aparelhos/renovar"),
        ("POST", "/api/v1/aparelhos/sair"),
        ("POST", "/api/v1/push/inscricoes"),
        ("POST", "/api/v1/leituras"),
        ("DELETE", "/api/v1/push/inscricoes/pi_abc-123"),
    ] {
        assert!(
            verificar_escopo_rota(&sess, metodo, rota, false).is_ok(),
            "leitura deveria permitir {metodo} {rota}"
        );
    }

    for (metodo, rota) in [
        ("POST", "/api/v1/auth/aparelhos/renovar"),
        ("POST", "/api/v1/auth/aparelhos/sair"),
        ("POST", "/api/v1/leitura/marcar"),
        ("DELETE", "/api/v1/push/inscricoes/"),
        ("DELETE", "/api/v1/push/inscricoes/../../conversas/123"),
        ("DELETE", "/api/v1/push/inscricoes/pi_1/extra"),
        ("DELETE", "/api/v1/push/inscricoes/pi_1?x=1"),
        ("DELETE", "/api/v1/push/inscricoes/.."),
    ] {
        assert_eq!(
            verificar_escopo_rota(&sess, metodo, rota, false)
                .err()
                .map(|e| e.status),
            Some(403),
            "leitura deveria recusar {metodo} {rota} com 403"
        );
    }

    Ok(())
}

#[tokio::test]
async fn m1_04_push_collapse_opaco_idor_inscricao_foco_e_conta_suspensa_aparelho_revogado() -> Res {
    let bancos = abrir_bancos_teste().await?;
    inserir_conta(
        &bancos.nucleo,
        "leo",
        "leo@exemplo.test",
        "administrador",
        "completo",
        "ativa",
    )
    .await?;
    inserir_conta(
        &bancos.nucleo,
        "ana",
        "ana@exemplo.test",
        "usuario",
        "completo",
        "ativa",
    )
    .await?;

    let cofre = Arc::new(Cofre::novo(CHAVE_COFRE_TESTE));
    let (ap_leo, _) = parear_aparelho_helper(
        &bancos,
        "leo",
        "iPhone Leo M1-04",
        PlataformaCliente::Ios,
        EscopoAparelho::Operacao,
        95,
        AGORA_BASE,
    )
    .await?;

    // 1. IDOR sem oráculo (404): `ana` não pode inscrever push nem registrar foco usando `ap_leo`
    assert_eq!(
        registrar_inscricao_push(
            &bancos.nucleo,
            &cofre,
            PedidoRegistrarInscricaoPush {
                pessoa: "ana",
                aparelho_id: Some(&ap_leo.aparelho_id),
                sessao_web_hash: None,
                canal: CanalPush::Apns,
                destino_claro: "1010101010101010101010101010101010101010101010101010101010101001",
                topico_app: "com.nucleo.app",
                agora_s: AGORA_BASE + 10,
            },
        )
        .await
        .err()
        .map(|e| e.status),
        Some(404)
    );
    assert_eq!(
        registrar_foco_ativo(
            &bancos.nucleo,
            "ana",
            &ap_leo.aparelho_id,
            "duvida",
            "duv-1",
            AGORA_BASE + 11,
        )
        .await
        .err()
        .map(|e| e.status),
        Some(404)
    );

    // Inscrição válida de `leo`
    registrar_inscricao_push(
        &bancos.nucleo,
        &cofre,
        PedidoRegistrarInscricaoPush {
            pessoa: "leo",
            aparelho_id: Some(&ap_leo.aparelho_id),
            sessao_web_hash: None,
            canal: CanalPush::Apns,
            destino_claro: "2020202020202020202020202020202020202020202020202020202020202001",
            topico_app: "com.nucleo.app",
            agora_s: AGORA_BASE + 12,
        },
    )
    .await?;

    let payload = PayloadPushNeutro::novo(
        RefOpacaPush::parse_estrito("0123456789abcdef0123456789abcdef")?,
        CategoriaPush::Duvida,
        1,
    );

    // 2. `collapse_id` em texto claro recusado por
    let env_noop = EnviadorPushTeste::novo(vec![]);
    let err_col = enviar_push_neutro(
        &bancos.nucleo,
        &bancos.eventos,
        &cofre,
        &env_noop,
        PedidoRoteamentoPush {
            pessoa: "leo",
            payload: payload.clone(),
            recurso_tipo: "duvida",
            recurso_id: "duv-77",
            chave_dedup: "m104:col-ruim",
            collapse_id: Some("leitura:duvida:duv-77"),
            excluir_aparelho_id: None,
            deslocamento_fuso_min: 0,
            agora_s: AGORA_BASE + 13,
        },
    )
    .await
    .err()
    .ok_or("collapse_id em texto claro deve ser bloqueado")?;
    assert_eq!(err_col.status, 400);
    assert_eq!(err_col.regra.as_deref(), Some("#897"));

    // 3. Conta suspensa recebe 0 pushes mesmo com inscrição `ativa = 1`
    inserir_conta(
        &bancos.nucleo,
        "admin_reserva_m104",
        "admin2@exemplo.test",
        "administrador",
        "completo",
        "ativa",
    )
    .await?;
    sqlx::query(
        "UPDATE auth_contas SET estado = 'suspensa', desativado_em = ? WHERE pessoa = 'leo'",
    )
    .bind(AGORA_BASE + 14)
    .execute(&bancos.nucleo)
    .await?;
    let rel_susp = enviar_push_neutro(
        &bancos.nucleo,
        &bancos.eventos,
        &cofre,
        &env_noop,
        PedidoRoteamentoPush {
            pessoa: "leo",
            payload: payload.clone(),
            recurso_tipo: "duvida",
            recurso_id: "duv-77",
            chave_dedup: "m104:susp",
            collapse_id: None,
            excluir_aparelho_id: None,
            deslocamento_fuso_min: 0,
            agora_s: AGORA_BASE + 15,
        },
    )
    .await?;
    assert_eq!(rel_susp.enviados, 0);
    assert!(env_noop.capturados().is_empty());

    // Reativa conta mas marca `sessoes_dispositivo.revogado_em` direto (simulando corrida sem desativar push_inscricoes)
    sqlx::query(
        "UPDATE auth_contas SET estado = 'ativa', desativado_em = NULL WHERE pessoa = 'leo'",
    )
    .execute(&bancos.nucleo)
    .await?;
    sqlx::query("UPDATE sessoes_dispositivo SET revogado_em = ? WHERE aparelho_id = ?")
        .bind(AGORA_BASE + 16)
        .bind(&ap_leo.aparelho_id)
        .execute(&bancos.nucleo)
        .await?;
    let rel_rev = enviar_push_neutro(
        &bancos.nucleo,
        &bancos.eventos,
        &cofre,
        &env_noop,
        PedidoRoteamentoPush {
            pessoa: "leo",
            payload,
            recurso_tipo: "duvida",
            recurso_id: "duv-77",
            chave_dedup: "m104:rev",
            collapse_id: None,
            excluir_aparelho_id: None,
            deslocamento_fuso_min: 0,
            agora_s: AGORA_BASE + 17,
        },
    )
    .await?;
    assert_eq!(rel_rev.enviados, 0);
    assert!(env_noop.capturados().is_empty());

    // E aparelho revogado não pode registrar nova inscrição nem foco ativo
    assert_eq!(
        registrar_inscricao_push(
            &bancos.nucleo,
            &cofre,
            PedidoRegistrarInscricaoPush {
                pessoa: "leo",
                aparelho_id: Some(&ap_leo.aparelho_id),
                sessao_web_hash: None,
                canal: CanalPush::Apns,
                destino_claro: "3030303030303030303030303030303030303030303030303030303030303002",
                topico_app: "com.nucleo.app",
                agora_s: AGORA_BASE + 18,
            },
        )
        .await
        .err()
        .map(|e| e.status),
        Some(401)
    );

    Ok(())
}

#[tokio::test]
async fn m1_05_nivel3_aparelho_confirmador_leitura_revalidada_e_rotas_canonicas() -> Res {
    // 1. Endurecimento de validar_rota_canonica_nivel3
    for ruim in [
        "/api/v1/a b",
        "/api/v1/user@evil",
        "/api/v1/%00",
        "/api/v1/%2e%2e/x",
        "/api/v1/a%2Fb",
        "/api/v1/a%5cb",
        "/api/v1//dup",
    ] {
        assert!(
            validar_rota_canonica_nivel3(ruim).is_err(),
            "rota perigosa deveria falhar: {ruim}"
        );
    }

    let bancos = abrir_bancos_teste().await?;
    inserir_conta(
        &bancos.nucleo,
        "leo",
        "leo@exemplo.test",
        "administrador",
        "completo",
        "ativa",
    )
    .await?;
    let (ap_admin_1, _) = parear_aparelho_helper(
        &bancos,
        "leo",
        "Desk Admin 1",
        PlataformaCliente::DesktopLinux,
        EscopoAparelho::Admin,
        96,
        AGORA_BASE,
    )
    .await?;
    let (ap_admin_2, _) = parear_aparelho_helper(
        &bancos,
        "leo",
        "Desk Admin 2",
        PlataformaCliente::DesktopWin,
        EscopoAparelho::Admin,
        97,
        AGORA_BASE + 5,
    )
    .await?;
    let (ap_op, _) = parear_aparelho_helper(
        &bancos,
        "leo",
        "Cel Op",
        PlataformaCliente::Ios,
        EscopoAparelho::Operacao,
        98,
        AGORA_BASE + 10,
    )
    .await?;

    let itens = vec![ItemAcaoNivel3 {
        metodo: MetodoMutacaoHttp::Post,
        rota_canonica: "/api/v1/subir/lotes/99/aprovar".to_owned(),
        payload: serde_json::json!({ "lote": 99 }),
        resumo_humano: "Aprovar lote 99".to_owned(),
    }];

    // 2. Desafio criado na Web (aparelho_origem_id = None)
    let d_web = criar_desafio_nivel3(
        &bancos.nucleo,
        &bancos.eventos,
        PedidoCriarDesafioNivel3 {
            pessoa: "leo".to_owned(),
            aparelho_origem_id: None,
            origem_http: "https://portal.exemplo.test".to_owned(),
            ip_prefixo: "203.0.113.0/24".to_owned(),
            acao_codigo: "subir_web".to_owned(),
            itens: itens.clone(),
            exige_fator_forte: true,
            ttl_s: 120,
            agora_s: AGORA_BASE + 20,
        },
    )
    .await?;

    // Leitura por aparelho `operacao` -> 403
    assert_eq!(
        ler_desafio_nivel3(
            &bancos.nucleo,
            "leo",
            Some(&ap_op.aparelho_id),
            &d_web.desafio_id,
            AGORA_BASE + 21,
        )
        .await
        .err()
        .map(|e| e.status),
        Some(403)
    );

    let verificador = VerificadorNivel3Teste;
    let prova_bio = ProvaFatorNivel3 {
        credencial_id: "bio-1".to_owned(),
        assinatura_ou_codigo: format!(
            "leo:{}:{}:biometria_aparelho",
            d_web.desafio_id, d_web.acao_hash_sha256
        )
        .into_bytes(),
        verificacao_usuario_presente: true,
    };

    // BiometriaAparelho sem `aparelho_confirmador_id` -> 403
    assert_eq!(
        confirmar_desafio_nivel3(
            &bancos.nucleo,
            &bancos.eventos,
            &verificador,
            PedidoConfirmarDesafioNivel3 {
                pessoa: "leo".to_owned(),
                aparelho_confirmador_id: None,
                desafio_id: d_web.desafio_id.clone(),
                acao_codigo: "subir_web".to_owned(),
                itens_executados: itens.clone(),
                fator: FatorNivel3::BiometriaAparelho,
                prova: prova_bio.clone(),
                agora_s: AGORA_BASE + 22,
            },
        )
        .await
        .err()
        .map(|e| (e.status, e.codigo)),
        Some((403, "nivel3_aparelho_confirmador_obrigatorio".to_owned()))
    );

    // Aparelho `operacao` tentando confirmar desafio da Web -> 403 escopo_proibido
    assert_eq!(
        confirmar_desafio_nivel3(
            &bancos.nucleo,
            &bancos.eventos,
            &verificador,
            PedidoConfirmarDesafioNivel3 {
                pessoa: "leo".to_owned(),
                aparelho_confirmador_id: Some(ap_op.aparelho_id.clone()),
                desafio_id: d_web.desafio_id.clone(),
                acao_codigo: "subir_web".to_owned(),
                itens_executados: itens.clone(),
                fator: FatorNivel3::BiometriaAparelho,
                prova: prova_bio.clone(),
                agora_s: AGORA_BASE + 23,
            },
        )
        .await
        .err()
        .map(|e| (e.status, e.codigo)),
        Some((403, "escopo_proibido".to_owned()))
    );

    // Aparelho `admin` confirma desafio da Web com BiometriaAparelho -> OK
    confirmar_desafio_nivel3(
        &bancos.nucleo,
        &bancos.eventos,
        &verificador,
        PedidoConfirmarDesafioNivel3 {
            pessoa: "leo".to_owned(),
            aparelho_confirmador_id: Some(ap_admin_1.aparelho_id.clone()),
            desafio_id: d_web.desafio_id,
            acao_codigo: "subir_web".to_owned(),
            itens_executados: itens.clone(),
            fator: FatorNivel3::BiometriaAparelho,
            prova: prova_bio,
            agora_s: AGORA_BASE + 24,
        },
    )
    .await?;

    // 3. Desafio criado por `ap_admin_1` não pode ser confirmado por `ap_admin_2` nem sem aparelho
    let d_ap1 = criar_desafio_nivel3(
        &bancos.nucleo,
        &bancos.eventos,
        PedidoCriarDesafioNivel3 {
            pessoa: "leo".to_owned(),
            aparelho_origem_id: Some(ap_admin_1.aparelho_id.clone()),
            origem_http: "https://portal.exemplo.test".to_owned(),
            ip_prefixo: "203.0.113.0/24".to_owned(),
            acao_codigo: "subir_ap1".to_owned(),
            itens: itens.clone(),
            exige_fator_forte: true,
            ttl_s: 120,
            agora_s: AGORA_BASE + 30,
        },
    )
    .await?;
    let prova_pk = ProvaFatorNivel3 {
        credencial_id: "pk-ap".to_owned(),
        assinatura_ou_codigo: format!(
            "leo:{}:{}:passkey",
            d_ap1.desafio_id, d_ap1.acao_hash_sha256
        )
        .into_bytes(),
        verificacao_usuario_presente: true,
    };
    assert_eq!(
        confirmar_desafio_nivel3(
            &bancos.nucleo,
            &bancos.eventos,
            &verificador,
            PedidoConfirmarDesafioNivel3 {
                pessoa: "leo".to_owned(),
                aparelho_confirmador_id: Some(ap_admin_2.aparelho_id),
                desafio_id: d_ap1.desafio_id.clone(),
                acao_codigo: "subir_ap1".to_owned(),
                itens_executados: itens,
                fator: FatorNivel3::Passkey,
                prova: prova_pk,
                agora_s: AGORA_BASE + 31,
            },
        )
        .await
        .err()
        .map(|e| (e.status, e.codigo)),
        Some((403, "nivel3_aparelho_divergente".to_owned()))
    );

    // 4. Suspender conta bloqueia imediatamente `ler_desafio_nivel3`
    inserir_conta(
        &bancos.nucleo,
        "admin_reserva_m105",
        "admin2_n3@exemplo.test",
        "administrador",
        "completo",
        "ativa",
    )
    .await?;
    sqlx::query(
        "UPDATE auth_contas SET estado = 'suspensa', desativado_em = ? WHERE pessoa = 'leo'",
    )
    .bind(AGORA_BASE + 32)
    .execute(&bancos.nucleo)
    .await?;
    assert_eq!(
        ler_desafio_nivel3(
            &bancos.nucleo,
            "leo",
            Some(&ap_admin_1.aparelho_id),
            &d_ap1.desafio_id,
            AGORA_BASE + 33,
        )
        .await
        .err()
        .map(|e| (e.status, e.codigo)),
        Some((403, "conta_suspensa".to_owned()))
    );

    Ok(())
}

#[tokio::test]
async fn m1_06_uploads_unix_permissoes_nofollow_idor_web_rollback_staging_e_limpeza_residuais()
-> Res {
    let bancos = abrir_bancos_teste().await?;
    inserir_conta(
        &bancos.nucleo,
        "leo",
        "leo@exemplo.test",
        "administrador",
        "completo",
        "ativa",
    )
    .await?;

    let dir = tempfile::tempdir()?;
    let staging_dir = dir.path().join("staging_seguro");
    let disco = ArmazemUploadDisco::novo(&staging_dir)?;
    let cfg = ConfigUpload::default();

    // 1. Permissões 0o700 na pasta e 0o600 no .part + recusa de symlink em Unix
    let sess_web = criar_sessao_upload(
        &bancos.nucleo,
        &disco,
        &cfg,
        PedidoCriarUpload {
            pessoa: "leo".to_owned(),
            aparelho_id: None,
            destino: DestinoUpload::Anexo,
            area_id: None,
            caminho_rel: None,
            nome: Some("seguro.txt".to_owned()),
            mime: "text/plain".to_owned(),
            tamanho_bytes: 10,
            sha256_cliente: None,
            politica_conflito: PoliticaConflitoUpload::Falhar,
            agora_s: AGORA_BASE,
        },
    )
    .await?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = std::fs::symlink_metadata(&staging_dir)?
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        let part_path = staging_dir.join(format!("{}.part", sess_web.upload_id));
        let part_mode = std::fs::symlink_metadata(&part_path)?.permissions().mode() & 0o777;
        assert_eq!(part_mode, 0o600);

        // Substitui .part por symlink apontando para arquivo externo -> recusado em gravar e ler!
        let alvo_externo = dir.path().join("segredo.txt");
        std::fs::write(&alvo_externo, b"0123456789")?;
        std::fs::remove_file(&part_path)?;
        std::os::unix::fs::symlink(&alvo_externo, &part_path)?;

        assert!(disco.gravar_chunk(&sess_web.upload_id, 0, b"hack").is_err());
        assert!(
            disco
                .calcular_sha256_completo(&sess_web.upload_id, 10)
                .is_err()
        );
        // Alvo externo permanece intocado
        assert_eq!(std::fs::read(&alvo_externo)?, b"0123456789");
    }

    // 2. Anti-IDOR simétrico: upload Web (aparelho_id = None) não pode ser escrito nem concluído por aparelho Some("ap_1")
    let mem = ArmazemUploadMemoria::novo();
    let sess_w2 = criar_sessao_upload(
        &bancos.nucleo,
        &mem,
        &cfg,
        PedidoCriarUpload {
            pessoa: "leo".to_owned(),
            aparelho_id: None,
            destino: DestinoUpload::Drive,
            area_id: None,
            caminho_rel: None,
            nome: Some("web.bin".to_owned()),
            mime: "application/octet-stream".to_owned(),
            tamanho_bytes: 4,
            sha256_cliente: None,
            politica_conflito: PoliticaConflitoUpload::Falhar,
            agora_s: AGORA_BASE + 1,
        },
    )
    .await?;
    assert_eq!(
        gravar_chunk_upload(
            &bancos.nucleo,
            &mem,
            PedidoGravarChunkUpload {
                pessoa: "leo",
                aparelho_id: Some("ap_1"),
                upload_id: &sess_w2.upload_id,
                offset_informado: 0,
                chunk: b"abcd",
                agora_s: AGORA_BASE + 2,
            },
        )
        .await
        .err()
        .map(|e| e.status),
        Some(404)
    );
    gravar_chunk_upload(
        &bancos.nucleo,
        &mem,
        PedidoGravarChunkUpload {
            pessoa: "leo",
            aparelho_id: None,
            upload_id: &sess_w2.upload_id,
            offset_informado: 0,
            chunk: b"abcd",
            agora_s: AGORA_BASE + 3,
        },
    )
    .await?;
    assert_eq!(
        concluir_upload(
            &bancos.nucleo,
            &mem,
            "leo",
            Some("ap_1"),
            &sess_w2.upload_id,
            None,
            AGORA_BASE + 4,
        )
        .await
        .err()
        .map(|e| e.status),
        Some(404)
    );

    // 3. `caminho_rel` e `nome` validados em qualquer destino
    assert_eq!(
        criar_sessao_upload(
            &bancos.nucleo,
            &mem,
            &cfg,
            PedidoCriarUpload {
                pessoa: "leo".to_owned(),
                aparelho_id: None,
                destino: DestinoUpload::Anexo,
                area_id: None,
                caminho_rel: Some("../escape.txt".to_owned()),
                nome: Some("ok.txt".to_owned()),
                mime: "text/plain".to_owned(),
                tamanho_bytes: 4,
                sha256_cliente: None,
                politica_conflito: PoliticaConflitoUpload::Falhar,
                agora_s: AGORA_BASE + 5,
            },
        )
        .await
        .err()
        .map(|e| e.codigo),
        Some("upload_caminho_invalido".to_owned())
    );
    assert_eq!(
        criar_sessao_upload(
            &bancos.nucleo,
            &mem,
            &cfg,
            PedidoCriarUpload {
                pessoa: "leo".to_owned(),
                aparelho_id: None,
                destino: DestinoUpload::Anexo,
                area_id: None,
                caminho_rel: None,
                nome: Some("../evil.txt".to_owned()),
                mime: "text/plain".to_owned(),
                tamanho_bytes: 4,
                sha256_cliente: None,
                politica_conflito: PoliticaConflitoUpload::Falhar,
                agora_s: AGORA_BASE + 6,
            },
        )
        .await
        .err()
        .map(|e| e.codigo),
        Some("upload_nome_invalido".to_owned())
    );

    // 4. Limpeza de órfãos varre residuais `'cancelada'` e não aborta o laço no primeiro erro
    struct ArmazemFalhaUm {
        interno: ArmazemUploadMemoria,
        id_falhar: Mutex<String>,
    }
    impl ArmazemUpload for ArmazemFalhaUm {
        fn criar_staging(&self, upload_id: &str) -> Result<(), ErroClienteNativo> {
            self.interno.criar_staging(upload_id)
        }
        fn gravar_chunk(
            &self,
            upload_id: &str,
            offset: u64,
            dados: &[u8],
        ) -> Result<(), ErroClienteNativo> {
            self.interno.gravar_chunk(upload_id, offset, dados)
        }
        fn truncar_staging(&self, upload_id: &str, tamanho: u64) -> Result<(), ErroClienteNativo> {
            self.interno.truncar_staging(upload_id, tamanho)
        }
        fn calcular_sha256_completo(
            &self,
            upload_id: &str,
            tamanho_esperado: u64,
        ) -> Result<String, ErroClienteNativo> {
            self.interno
                .calcular_sha256_completo(upload_id, tamanho_esperado)
        }
        fn remover_staging(&self, upload_id: &str) -> Result<bool, ErroClienteNativo> {
            let alvo = self.id_falhar.lock().map(|s| s.clone()).unwrap_or_default();
            if upload_id == alvo {
                return Err(ErroClienteNativo::erro_interno(
                    "io_erro_simulado",
                    "falha simulada de disco",
                ));
            }
            self.interno.remover_staging(upload_id)
        }
    }

    let arm_falha = ArmazemFalhaUm {
        interno: ArmazemUploadMemoria::novo(),
        id_falhar: Mutex::new(String::new()),
    };
    let s_fail = criar_sessao_upload(
        &bancos.nucleo,
        &arm_falha,
        &cfg,
        PedidoCriarUpload {
            pessoa: "leo".to_owned(),
            aparelho_id: None,
            destino: DestinoUpload::Anexo,
            area_id: None,
            caminho_rel: None,
            nome: Some("a.bin".to_owned()),
            mime: "application/octet-stream".to_owned(),
            tamanho_bytes: 5,
            sha256_cliente: None,
            politica_conflito: PoliticaConflitoUpload::Falhar,
            agora_s: AGORA_BASE + 10,
        },
    )
    .await?;
    let s_residual = criar_sessao_upload(
        &bancos.nucleo,
        &arm_falha,
        &cfg,
        PedidoCriarUpload {
            pessoa: "leo".to_owned(),
            aparelho_id: None,
            destino: DestinoUpload::Anexo,
            area_id: None,
            caminho_rel: None,
            nome: Some("b.bin".to_owned()),
            mime: "application/octet-stream".to_owned(),
            tamanho_bytes: 5,
            sha256_cliente: None,
            politica_conflito: PoliticaConflitoUpload::Falhar,
            agora_s: AGORA_BASE + 10,
        },
    )
    .await?;
    // Marca s_residual como cancelada deixando o staging órfão para trás
    sqlx::query("UPDATE uploads_sessoes SET estado = 'cancelada' WHERE upload_id = ?")
        .bind(&s_residual.upload_id)
        .execute(&bancos.nucleo)
        .await?;
    if let Ok(mut g) = arm_falha.id_falhar.lock() {
        *g = s_fail.upload_id.clone();
    }

    let res_limp =
        limpar_uploads_orfaos_expirados(&bancos.nucleo, &arm_falha, AGORA_BASE + 90_000).await?;
    assert!(
        res_limp
            .erros_remocao
            .iter()
            .any(|(id, _)| id == &s_fail.upload_id),
        "erro no primeiro staging deve ser registrado sem abortar o laço"
    );
    assert!(
        res_limp.staging_removidos.contains(&s_residual.upload_id),
        "staging residual de sessão cancelada deve ser limpo mesmo após erro em outro item"
    );
    assert!(!arm_falha.interno.contem(&s_residual.upload_id));

    Ok(())
}

#[tokio::test]
async fn m1_07_pareamento_sas_vinculado_sem_sas_no_fio_retry_indice_429_e_nivel3_real() -> Res {
    // 1. SAS muda quando chave_servidor ou credencial muda (`CM-10.3`)
    let base = ParametrosSasPareamento {
        desafio_id: "des-1",
        compromisso_hash: &"a".repeat(64),
        chave_publica_aparelho_b64url: "chave-aparelho-1",
        chave_publica_servidor_b64url: "chave-servidor-A",
        credencial_hash: &"1".repeat(64),
        nonce_cliente_hex: &"2".repeat(64),
        nonce_servidor_hex: &"3".repeat(64),
    };
    let sas_base = derivar_sas_4_digitos(&base);
    let sas_srv_b = derivar_sas_4_digitos(&ParametrosSasPareamento {
        chave_publica_servidor_b64url: "chave-servidor-B",
        ..base
    });
    let sas_cred_b = derivar_sas_4_digitos(&ParametrosSasPareamento {
        credencial_hash: &"9".repeat(64),
        ..base
    });
    assert_ne!(sas_base, sas_srv_b);
    assert_ne!(sas_base, sas_cred_b);

    let bancos = abrir_bancos_teste().await?;
    inserir_conta(
        &bancos.nucleo,
        "leo",
        "leo@exemplo.test",
        "administrador",
        "completo",
        "ativa",
    )
    .await?;

    // 2. Retry em colisão de `indice_publico` + `429 pareamento_indices_esgotados` + expurgo de vencidos
    let d1 = criar_desafio_pareamento_com_sorteio(
        &bancos.nucleo,
        &bancos.eventos,
        PedidoCriarDesafioPareamento {
            pessoa: "leo",
            escopo_sugerido: EscopoAparelho::Operacao,
            ttl_s: 60,
            origem_http: "https://portal.exemplo.test",
            agora_s: AGORA_BASE,
        },
        || Ok("ABCD123456".to_owned()),
    )
    .await?;
    assert_eq!(d1.indice_publico, "ABCD");

    // 1ª tentativa colide em "ABCD", 2ª sorteia "EFGH" -> sucesso sem 500!
    let mut seq_cods = vec!["ABCD999999".to_owned(), "EFGH999999".to_owned()].into_iter();
    let d2 = criar_desafio_pareamento_com_sorteio(
        &bancos.nucleo,
        &bancos.eventos,
        PedidoCriarDesafioPareamento {
            pessoa: "leo",
            escopo_sugerido: EscopoAparelho::Operacao,
            ttl_s: 60,
            origem_http: "https://portal.exemplo.test",
            agora_s: AGORA_BASE + 1,
        },
        || {
            seq_cods
                .next()
                .ok_or_else(|| ErroClienteNativo::erro_interno("teste", "sem codigo"))
        },
    )
    .await?;
    assert_eq!(d2.indice_publico, "EFGH");

    // Esgotando todas as MAX_TENTATIVAS_INDICE_PUBLICO tentativas em colisão -> 429
    let mut chamadas = 0usize;
    let err_429 = criar_desafio_pareamento_com_sorteio(
        &bancos.nucleo,
        &bancos.eventos,
        PedidoCriarDesafioPareamento {
            pessoa: "leo",
            escopo_sugerido: EscopoAparelho::Operacao,
            ttl_s: 60,
            origem_http: "https://portal.exemplo.test",
            agora_s: AGORA_BASE + 2,
        },
        || {
            chamadas += 1;
            Ok("ABCD777777".to_owned())
        },
    )
    .await
    .err()
    .ok_or("colisões esgotadas devem devolver 429")?;
    assert_eq!(chamadas, MAX_TENTATIVAS_INDICE_PUBLICO);
    assert_eq!(err_429.status, 429);
    assert_eq!(err_429.codigo, "pareamento_indices_esgotados");

    // Após vencer TTL (+61 s), expurgo automático libera "ABCD" novamente!
    let d3 = criar_desafio_pareamento_com_sorteio(
        &bancos.nucleo,
        &bancos.eventos,
        PedidoCriarDesafioPareamento {
            pessoa: "leo",
            escopo_sugerido: EscopoAparelho::Admin,
            ttl_s: 120,
            origem_http: "https://portal.exemplo.test",
            agora_s: AGORA_BASE + 61,
        },
        || Ok("ABCD555555".to_owned()),
    )
    .await?;
    assert_eq!(d3.indice_publico, "ABCD");

    // 3. Pareamento `admin` exige desafio `admin_nivel3` real com `exige_fator_forte = true`,
    //    hash exato de `{desafio_id, chave_publica, escopo, nome, plataforma}` e uso único!
    let assinador = AssinadorHmacTeste::novo("srv-m107", b"segredo-srv-m107");
    let verificador = VerificadorHmacTeste;
    let chave_pub = b64url_codificar(&[107u8; 32]);
    let nonce_cli = [17u8; 32];
    let nonce_cli_hex = nucleo_subir::c4::codificar_hex(&nonce_cli);
    let comp = calcular_compromisso_hex(&chave_pub, &nonce_cli)?;
    let cred = CredencialPareamento::CodigoCurto(d3.codigo_curto.como_str()?.to_owned());

    let c3 = fase1_commit_pareamento(
        &bancos.nucleo,
        &bancos.eventos,
        &assinador,
        PedidoCommitPareamento {
            credencial: cred.clone(),
            compromisso_hash: comp.clone(),
            agora_s: AGORA_BASE + 62,
        },
    )
    .await?;
    let msg_p = montar_mensagem_prova_posse(
        &c3.desafio_id,
        &comp,
        &c3.nonce_servidor_hex,
        &nonce_cli_hex,
        AlgoritmoChaveAparelho::Ed25519,
        PlataformaCliente::DesktopLinux,
        "Workstation Admin",
    );
    let r3 = fase2_revelar_pareamento(
        &bancos.nucleo,
        &bancos.eventos,
        &verificador,
        PedidoRevealPareamento {
            desafio_id: c3.desafio_id.clone(),
            chave_publica_b64url: chave_pub.clone(),
            nonce_cliente_hex: nonce_cli_hex.clone(),
            algoritmo: AlgoritmoChaveAparelho::Ed25519,
            plataforma: PlataformaCliente::DesktopLinux,
            nome_aparelho: "Workstation Admin".to_owned(),
            prova_posse_assinatura: VerificadorHmacTeste::assinar_posse(&chave_pub, &msg_p),
            agora_s: AGORA_BASE + 63,
        },
    )
    .await?;
    assert!(!serde_json::to_string(&r3)?.contains("\"sas\""));

    let cred_h = calcular_hash_credencial_pareamento(&c3.desafio_id, &cred)?;
    let sas3 = derivar_sas_4_digitos(&ParametrosSasPareamento {
        desafio_id: &c3.desafio_id,
        compromisso_hash: &comp,
        chave_publica_aparelho_b64url: &chave_pub,
        chave_publica_servidor_b64url: &c3.chave_servidor_pub_b64url,
        credencial_hash: &cred_h,
        nonce_cliente_hex: &nonce_cli_hex,
        nonce_servidor_hex: &c3.nonce_servidor_hex,
    });

    // Desafio Nível 3 com payload de OUTRO nome -> 403
    let n3_nome_errado = criar_e_confirmar_nivel3_pareamento_admin(
        &bancos,
        "leo",
        montar_item_nivel3_pareamento_admin(
            &c3.desafio_id,
            &chave_pub,
            EscopoAparelho::Admin,
            "Outro Nome",
            PlataformaCliente::DesktopLinux,
        ),
        AGORA_BASE + 64,
    )
    .await?;
    assert_eq!(
        confirmar_pareamento(
            &bancos.nucleo,
            &bancos.eventos,
            PedidoConfirmacaoPareamento {
                pessoa: "leo".to_owned(),
                desafio_id: c3.desafio_id.clone(),
                sas_digitado: sas3.clone(),
                escopo_concedido: EscopoAparelho::Admin,
                desafio_nivel3_id: Some(n3_nome_errado),
                ultimo_ip: "203.0.113.10".to_owned(),
                agora_s: AGORA_BASE + 66,
            },
        )
        .await
        .err()
        .map(|e| (e.status, e.codigo)),
        Some((403, "admin_requer_passkey_nivel3".to_owned()))
    );

    // Desafio Nível 3 consumido apenas com TOTP (`exige_fator_forte = false`) -> 403!
    let item_ok = montar_item_nivel3_pareamento_admin(
        &c3.desafio_id,
        &chave_pub,
        EscopoAparelho::Admin,
        "Workstation Admin",
        PlataformaCliente::DesktopLinux,
    );
    let n3_totp_res = criar_desafio_nivel3(
        &bancos.nucleo,
        &bancos.eventos,
        PedidoCriarDesafioNivel3 {
            pessoa: "leo".to_owned(),
            aparelho_origem_id: None,
            origem_http: "https://portal.exemplo.test".to_owned(),
            ip_prefixo: "203.0.113.0/24".to_owned(),
            acao_codigo: ACAO_NIVEL3_PAREAR_ADMIN.to_owned(),
            itens: vec![item_ok.clone()],
            exige_fator_forte: false,
            ttl_s: 120,
            agora_s: AGORA_BASE + 67,
        },
    )
    .await?;
    let n3_totp = confirmar_desafio_nivel3(
        &bancos.nucleo,
        &bancos.eventos,
        &VerificadorNivel3Teste,
        PedidoConfirmarDesafioNivel3 {
            pessoa: "leo".to_owned(),
            aparelho_confirmador_id: None,
            desafio_id: n3_totp_res.desafio_id.clone(),
            acao_codigo: ACAO_NIVEL3_PAREAR_ADMIN.to_owned(),
            itens_executados: vec![item_ok],
            fator: FatorNivel3::Totp,
            prova: ProvaFatorNivel3 {
                credencial_id: "totp-1".to_owned(),
                assinatura_ou_codigo: format!(
                    "leo:{}:{}:totp",
                    n3_totp_res.desafio_id, n3_totp_res.acao_hash_sha256
                )
                .into_bytes(),
                verificacao_usuario_presente: false,
            },
            agora_s: AGORA_BASE + 68,
        },
    )
    .await?;
    assert_eq!(
        confirmar_pareamento(
            &bancos.nucleo,
            &bancos.eventos,
            PedidoConfirmacaoPareamento {
                pessoa: "leo".to_owned(),
                desafio_id: c3.desafio_id.clone(),
                sas_digitado: sas3.clone(),
                escopo_concedido: EscopoAparelho::Admin,
                desafio_nivel3_id: Some(n3_totp.desafio_id),
                ultimo_ip: "203.0.113.10".to_owned(),
                agora_s: AGORA_BASE + 69,
            },
        )
        .await
        .err()
        .map(|e| (e.status, e.codigo)),
        Some((403, "admin_requer_passkey_nivel3".to_owned()))
    );

    // Desafio Nível 3 forte exato -> OK!
    let n3_ok = criar_e_confirmar_nivel3_pareamento_admin(
        &bancos,
        "leo",
        montar_item_nivel3_pareamento_admin(
            &c3.desafio_id,
            &chave_pub,
            EscopoAparelho::Admin,
            "Workstation Admin",
            PlataformaCliente::DesktopLinux,
        ),
        AGORA_BASE + 70,
    )
    .await?;
    let pareado = confirmar_pareamento(
        &bancos.nucleo,
        &bancos.eventos,
        PedidoConfirmacaoPareamento {
            pessoa: "leo".to_owned(),
            desafio_id: c3.desafio_id,
            sas_digitado: sas3,
            escopo_concedido: EscopoAparelho::Admin,
            desafio_nivel3_id: Some(n3_ok),
            ultimo_ip: "203.0.113.10".to_owned(),
            agora_s: AGORA_BASE + 72,
        },
    )
    .await?;
    assert_eq!(pareado.escopo, EscopoAparelho::Admin);

    Ok(())
}

#[tokio::test]
async fn m1_08_delta_borda_retencao_g1_0_indice_009_e_a4_seq_zero_aparelho_bloqueado() -> Res {
    let bancos = abrir_bancos_teste().await?;
    inserir_conta(
        &bancos.nucleo,
        "leo",
        "leo@exemplo.test",
        "administrador",
        "completo",
        "ativa",
    )
    .await?;

    // 1. Índice `idx_ev_consumo_pessoa_seq` criado pela migração 009
    let idx: Option<String> = sqlx::query(
        "SELECT name FROM sqlite_master WHERE type = 'index' AND name = 'idx_ev_consumo_pessoa_seq'",
    )
    .fetch_optional(&bancos.eventos)
    .await?
    .and_then(|r| r.try_get("name").ok());
    assert_eq!(idx.as_deref(), Some("idx_ev_consumo_pessoa_seq"));

    // 2. Evento velho (< 7 dias, ainda não podado) + evento novo com cursor `g1:0` -> Ressincronizar(ForaDaRetencao)
    let agora = AGORA_BASE + 10 * 86_400;
    sqlx::query(
        "INSERT INTO eventos_consumo \
         (seq_global, evento_id, pessoa, nome, envelope_json, tamanho_bytes, criado_em) \
         VALUES (1, 1, 'leo', 'antigo', '{}', 2, ?), (2, 2, 'leo', 'novo', '{}', 2, ?)",
    )
    .bind(AGORA_BASE)
    .bind(agora - 10)
    .execute(&bancos.eventos)
    .await?;

    let resp = sincronizar_delta(
        &bancos.eventos,
        &bancos.nucleo,
        PedidoSincronizarDelta {
            pessoa: "leo",
            credencial_ref: "ap_m108",
            cursor_str: Some("g1:0"),
            limite: 50,
            agora_s: agora,
        },
    )
    .await?;
    assert_eq!(resp.modo, ModoDelta::Ressincronizar);
    assert_eq!(
        resp.motivo_ressincronizar,
        Some(MotivoRessincronizar::ForaDaRetencao)
    );

    // 3. Guarda A4 rejeita `evento_alvo_seq == 0` com `visto = g1:0` sem nada entregue (`403`)
    assert_eq!(
        validar_guarda_a4(
            &bancos.nucleo,
            &bancos.eventos,
            PedidoGuardaA4 {
                pessoa: "leo",
                credencial_ref: "ap_m108_novo",
                visto_ate_evento_id: "g1:0",
                origem_declarada: OrigemEntradaA4::App,
                contexto_servidor: OrigemEntradaA4::App,
                auxiliado_por_ditado: false,
                ator_humano_direto: true,
                aparelho_desbloqueado: true,
                exige_confirmacao_2_passos: true,
                evento_alvo_seq: 0,
                confirmado_na_tela: true,
                agora_s: agora,
            },
        )
        .await
        .err()
        .map(|e| (e.status, e.codigo)),
        Some((403, "a4_confirmacao_humana_exigida".to_owned()))
    );

    // 4. Aparelho bloqueado falha tanto em 2 passos quanto em resposta pela notificação (`CTM-18`)
    registrar_entrega_a4(&bancos.nucleo, "leo", "ap_m108_novo", 5, agora).await?;
    assert_eq!(
        validar_guarda_a4(
            &bancos.nucleo,
            &bancos.eventos,
            PedidoGuardaA4 {
                pessoa: "leo",
                credencial_ref: "ap_m108_novo",
                visto_ate_evento_id: "g1:5",
                origem_declarada: OrigemEntradaA4::App,
                contexto_servidor: OrigemEntradaA4::App,
                auxiliado_por_ditado: false,
                ator_humano_direto: true,
                aparelho_desbloqueado: false,
                exige_confirmacao_2_passos: true,
                evento_alvo_seq: 5,
                confirmado_na_tela: true,
                agora_s: agora + 1,
            },
        )
        .await
        .err()
        .map(|e| (e.status, e.codigo)),
        Some((403, "a4_confirmacao_humana_exigida".to_owned()))
    );
    assert_eq!(
        validar_guarda_a4(
            &bancos.nucleo,
            &bancos.eventos,
            PedidoGuardaA4 {
                pessoa: "leo",
                credencial_ref: "ap_m108_novo",
                visto_ate_evento_id: "g1:5",
                origem_declarada: OrigemEntradaA4::Notificacao,
                contexto_servidor: OrigemEntradaA4::Notificacao,
                auxiliado_por_ditado: false,
                ator_humano_direto: true,
                aparelho_desbloqueado: false,
                exige_confirmacao_2_passos: false,
                evento_alvo_seq: 5,
                confirmado_na_tela: false,
                agora_s: agora + 2,
            },
        )
        .await
        .err()
        .map(|e| (e.status, e.codigo)),
        Some((403, "a4_aparelho_bloqueado".to_owned()))
    );

    Ok(())
}

#[tokio::test]
async fn m1_09_range_rfc9110_paridade_apns_loc_key_e_backoff_atomico() -> Res {
    let etag = gerar_etag_forte_sha256(&"a".repeat(64))?;

    // 1. Paridade RFC 9110 / `servico/src/arquivos.rs`:
    assert_eq!(
        avaliar_requisicao_range(100, &etag, Some("Bytes=0-1"), None)?.status_http(),
        206
    );
    for sintaxe_invalida in [
        "items=0-5",
        "bytes=",
        "bytes=abc",
        "bytes=-",
        "bytes=+0-+1",
        "bytes= 0 - 1",
        "bytes=500-100",
    ] {
        assert_eq!(
            avaliar_requisicao_range(100, &etag, Some(sintaxe_invalida), None)?.status_http(),
            200,
            "sintaxe Range inválida deveria ignorar (200): {sintaxe_invalida}"
        );
    }
    for insatisfazivel in ["bytes=0-1, 4-5", "bytes=100-120", "bytes=-0"] {
        assert_eq!(
            avaliar_requisicao_range(100, &etag, Some(insatisfazivel), None)?,
            DecisaoRange::NaoSatisfazivel416 {
                content_range: "bytes */100".to_owned(),
            }
        );
    }
    // Arquivo de 0 bytes: 200 sem Range, 416 bytes */0 com Range válido
    assert_eq!(
        avaliar_requisicao_range(0, &etag, None, None)?.status_http(),
        200
    );
    assert_eq!(
        avaliar_requisicao_range(0, &etag, Some("bytes=0-1"), None)?,
        DecisaoRange::NaoSatisfazivel416 {
            content_range: "bytes */0".to_owned(),
        }
    );

    // 2. APNs visível emite `aps.alert = {"loc-key":"AVISO_NEUTRO"}` + `mutable-content: 1` (sem `content-available`)
    let ref_ok = RefOpacaPush::parse_estrito("0123456789abcdef0123456789abcdef")?;
    let p_vis = PayloadPushNeutro::novo(ref_ok.clone(), CategoriaPush::Duvida, 2);
    let json_apns_vis =
        EnvelopePushProvedor::construir(CanalPush::Apns, &p_vis).serializar_json_verificado()?;
    assert!(json_apns_vis.contains(r#""alert":{"loc-key":"AVISO_NEUTRO"}"#));
    assert!(json_apns_vis.contains(r#""mutable-content":1"#));
    assert!(!json_apns_vis.contains("content-available"));

    let p_sil = PayloadPushNeutro::novo(ref_ok, CategoriaPush::Leitura, 0);
    let json_apns_sil =
        EnvelopePushProvedor::construir(CanalPush::Apns, &p_sil).serializar_json_verificado()?;
    assert!(json_apns_sil.contains(r#""content-available":1"#));
    assert!(!json_apns_sil.contains("mutable-content"));
    assert!(!json_apns_sil.contains("alert"));

    // Misturar content-available + mutable-content ou usar loc-key/body arbitrário continua bloqueado por !
    for proibido in [
        r#"{"aps":{"alert":{"loc-key":"OUTRA_CHAVE"},"mutable-content":1},"ref":"0123456789abcdef0123456789abcdef","cat":"duvida","n":1}"#,
        r#"{"aps":{"alert":{"loc-key":"AVISO_NEUTRO","body":"vazou"},"mutable-content":1},"ref":"0123456789abcdef0123456789abcdef","cat":"duvida","n":1}"#,
        r#"{"aps":{"content-available":1,"mutable-content":1},"ref":"0123456789abcdef0123456789abcdef","cat":"duvida","n":1}"#,
    ] {
        assert_eq!(
            validar_json_push_estritamente_neutro(proibido)
                .err()
                .and_then(|e| e.regra),
            Some("#897".to_owned()),
            "payload APNs proibido deveria falhar por #897: {proibido}"
        );
    }

    // 3. Incremento atômico de `falhas_consecutivas` em SQL no backoff
    let bancos = abrir_bancos_teste().await?;
    inserir_conta(
        &bancos.nucleo,
        "leo",
        "leo@exemplo.test",
        "administrador",
        "completo",
        "ativa",
    )
    .await?;
    let cofre = Arc::new(Cofre::novo(CHAVE_COFRE_TESTE));
    let (ap, _) = parear_aparelho_helper(
        &bancos,
        "leo",
        "iPhone Backoff",
        PlataformaCliente::Ios,
        EscopoAparelho::Operacao,
        99,
        AGORA_BASE,
    )
    .await?;
    let insc = registrar_inscricao_push(
        &bancos.nucleo,
        &cofre,
        PedidoRegistrarInscricaoPush {
            pessoa: "leo",
            aparelho_id: Some(&ap.aparelho_id),
            sessao_web_hash: None,
            canal: CanalPush::Apns,
            destino_claro: "4040404040404040404040404040404040404040404040404040404040404001",
            topico_app: "com.nucleo.app",
            agora_s: AGORA_BASE + 10,
        },
    )
    .await?;
    let env_503 = EnviadorPushTeste::novo(vec![
        ResultadoEnvioPush::FalhaTemporaria {
            codigo_http: 503,
            retry_after_s: Some(1),
        },
        ResultadoEnvioPush::FalhaTemporaria {
            codigo_http: 503,
            retry_after_s: Some(1),
        },
    ]);
    enviar_push_neutro(
        &bancos.nucleo,
        &bancos.eventos,
        &cofre,
        &env_503,
        PedidoRoteamentoPush {
            pessoa: "leo",
            payload: p_vis.clone(),
            recurso_tipo: "duvida",
            recurso_id: "bo-1",
            chave_dedup: "bo:1",
            collapse_id: None,
            excluir_aparelho_id: None,
            deslocamento_fuso_min: 0,
            agora_s: AGORA_BASE + 20,
        },
    )
    .await?;
    enviar_push_neutro(
        &bancos.nucleo,
        &bancos.eventos,
        &cofre,
        &env_503,
        PedidoRoteamentoPush {
            pessoa: "leo",
            payload: p_vis,
            recurso_tipo: "duvida",
            recurso_id: "bo-1",
            chave_dedup: "bo:2",
            collapse_id: None,
            excluir_aparelho_id: None,
            deslocamento_fuso_min: 0,
            agora_s: AGORA_BASE + 55,
        },
    )
    .await?;
    let falhas: i64 = sqlx::query(
        "SELECT falhas_consecutivas FROM push_inscricoes_estado WHERE inscricao_id = ?",
    )
    .bind(&insc)
    .fetch_one(&bancos.nucleo)
    .await?
    .try_get("falhas_consecutivas")?;
    assert_eq!(falhas, 2);

    Ok(())
}

#[tokio::test]
async fn m1_10_segredo_opaco_trigger_update_dpop_alg_invalido_e_preferencias_push() -> Res {
    // 1. SegredoOpaco PartialEq constante
    assert_eq!(
        SegredoOpaco::de_texto("abc-123".to_owned()),
        SegredoOpaco::de_texto("abc-123".to_owned())
    );
    assert_ne!(
        SegredoOpaco::de_texto("abc-123".to_owned()),
        SegredoOpaco::de_texto("abc-124".to_owned())
    );

    let bancos = abrir_bancos_teste().await?;
    inserir_conta(
        &bancos.nucleo,
        "leo",
        "leo@exemplo.test",
        "administrador",
        "completo",
        "ativa",
    )
    .await?;
    inserir_conta(
        &bancos.nucleo,
        "comum",
        "comum@exemplo.test",
        "usuario",
        "completo",
        "ativa",
    )
    .await?;

    // 2. Trigger `BEFORE UPDATE OF escopo, pessoa` em `sessoes_dispositivo` impede elevar não-admin para `admin`
    let (ap_comum, _) = parear_aparelho_helper(
        &bancos,
        "comum",
        "Cel Comum",
        PlataformaCliente::Android,
        EscopoAparelho::Operacao,
        101,
        AGORA_BASE,
    )
    .await?;
    let upd_admin =
        sqlx::query("UPDATE sessoes_dispositivo SET escopo = 'admin' WHERE aparelho_id = ?")
            .bind(&ap_comum.aparelho_id)
            .execute(&bancos.nucleo)
            .await;
    assert!(
        upd_admin.is_err(),
        "trigger BEFORE UPDATE deve impedir elevação para escopo admin em conta não-administradora"
    );

    // 3. `dpop_alg_invalido` no refresh revoga a família do aparelho (`401 aparelho_revogado`)
    let cofre = Arc::new(Cofre::novo(CHAVE_COFRE_TESTE));
    let buffer_graca = BufferGracaRefresh::novo(Arc::clone(&cofre))?;
    let (ap_leo, chave_leo) = parear_aparelho_helper(
        &bancos,
        "leo",
        "Cel Alg M1-10",
        PlataformaCliente::Ios,
        EscopoAparelho::Operacao,
        102,
        AGORA_BASE + 10,
    )
    .await?;
    let rt = ap_leo.tokens.refresh_token.como_str()?.to_owned();
    let url_ren = "https://portal.exemplo.test/api/v1/aparelhos/renovar";
    let header_es256 = serde_json::json!({
        "typ": "dpop+jwt",
        "alg": "ES256",
        "jwk": { "kty": "OKP", "crv": "Ed25519", "x": chave_leo },
    });
    let payload_dpop = serde_json::json!({
        "jti": "jti-m110-alg",
        "htm": "POST",
        "htu": url_ren,
        "iat": AGORA_BASE + 20,
        "ath": calcular_sha256_b64url(rt.as_bytes()),
    });
    let h_b64 = b64url_codificar(&serde_json::to_vec(&header_es256)?);
    let p_b64 = b64url_codificar(&serde_json::to_vec(&payload_dpop)?);
    let jwt_alg_errado = format!("{h_b64}.{p_b64}.AAAA");

    let err_alg = renovar_sessao(
        &bancos.nucleo,
        &bancos.eventos,
        &buffer_graca,
        &VerificadorHmacTeste,
        PedidoRenovacaoSessao {
            refresh_token: &rt,
            prova_dpop_jwt: &jwt_alg_errado,
            url_renovacao: url_ren,
            rotacionar_avisos_token: false,
            agora_s: AGORA_BASE + 20,
        },
    )
    .await
    .err()
    .ok_or("dpop_alg_invalido no refresh deve revogar família")?;
    assert_eq!(err_alg.status, 401);
    assert_eq!(err_alg.codigo, CODIGO_APARELHO_REVOGADO);

    // 4. Meia-janela DND (`Some`/`None`) e fuso fora de `-720..=840` recusados com 400
    assert_eq!(
        salvar_preferencias_push(
            &bancos.nucleo,
            "leo",
            &PreferenciasPush {
                silencio_inicio_min: Some(600),
                silencio_fim_min: None,
                ..PreferenciasPush::default()
            },
            AGORA_BASE + 30,
        )
        .await
        .err()
        .map(|e| e.status),
        Some(400)
    );
    let env_noop = EnviadorPushTeste::novo(vec![]);
    let payload = PayloadPushNeutro::novo(
        RefOpacaPush::parse_estrito("0123456789abcdef0123456789abcdef")?,
        CategoriaPush::Duvida,
        1,
    );
    for fuso_invalido in [-721_i32, 841_i32] {
        assert_eq!(
            enviar_push_neutro(
                &bancos.nucleo,
                &bancos.eventos,
                &cofre,
                &env_noop,
                PedidoRoteamentoPush {
                    pessoa: "leo",
                    payload: payload.clone(),
                    recurso_tipo: "duvida",
                    recurso_id: "fuso",
                    chave_dedup: "fuso:1",
                    collapse_id: None,
                    excluir_aparelho_id: None,
                    deslocamento_fuso_min: fuso_invalido,
                    agora_s: AGORA_BASE + 35,
                },
            )
            .await
            .err()
            .map(|e| e.status),
            Some(400)
        );
    }

    Ok(())
}

// DeepSeek 1214 #11: chunk que falha no meio da escrita (disco cheio) não deixa o staging maior
// que o `offset_bytes` do banco; o reenvio com o mesmo offset passa e o upload conclui.
#[tokio::test]
async fn upload_chunk_que_falha_no_meio_volta_ao_offset_e_o_reenvio_passa() -> Res {
    struct ArmazemEscritaParcial {
        interno: ArmazemUploadMemoria,
        falhar: Mutex<bool>,
    }
    impl ArmazemUpload for ArmazemEscritaParcial {
        fn criar_staging(&self, upload_id: &str) -> Result<(), ErroClienteNativo> {
            self.interno.criar_staging(upload_id)
        }
        fn gravar_chunk(
            &self,
            upload_id: &str,
            offset: u64,
            dados: &[u8],
        ) -> Result<(), ErroClienteNativo> {
            let falhar = self.falhar.lock().map(|mut f| std::mem::take(&mut *f));
            if falhar.unwrap_or(false) {
                // Metade do chunk chega ao disco e o resto falha, como num disco cheio.
                self.interno
                    .gravar_chunk(upload_id, offset, &dados[..dados.len() / 2])?;
                return Err(ErroClienteNativo::erro_interno(
                    "upload_staging_gravar",
                    "disco cheio simulado",
                ));
            }
            self.interno.gravar_chunk(upload_id, offset, dados)
        }
        fn truncar_staging(&self, upload_id: &str, tamanho: u64) -> Result<(), ErroClienteNativo> {
            self.interno.truncar_staging(upload_id, tamanho)
        }
        fn calcular_sha256_completo(
            &self,
            upload_id: &str,
            tamanho_esperado: u64,
        ) -> Result<String, ErroClienteNativo> {
            self.interno
                .calcular_sha256_completo(upload_id, tamanho_esperado)
        }
        fn remover_staging(&self, upload_id: &str) -> Result<bool, ErroClienteNativo> {
            self.interno.remover_staging(upload_id)
        }
    }

    let bancos = abrir_bancos_teste().await?;
    inserir_conta(
        &bancos.nucleo,
        "leo",
        "leo@exemplo.test",
        "administrador",
        "completo",
        "ativa",
    )
    .await?;
    let armazem = ArmazemEscritaParcial {
        interno: ArmazemUploadMemoria::novo(),
        falhar: Mutex::new(false),
    };
    let cfg = ConfigUpload::default();
    let parte1 = b"cabecalho-de-midia-";
    let parte2 = b"corpo-completo-verificado-1234567890";
    let mut completo = Vec::new();
    completo.extend_from_slice(parte1);
    completo.extend_from_slice(parte2);
    let sess = criar_sessao_upload(
        &bancos.nucleo,
        &armazem,
        &cfg,
        PedidoCriarUpload {
            pessoa: "leo".to_owned(),
            aparelho_id: Some("ap_1".to_owned()),
            destino: DestinoUpload::Anexo,
            area_id: None,
            caminho_rel: None,
            nome: Some("doc.pdf".to_owned()),
            mime: "application/pdf".to_owned(),
            tamanho_bytes: u64::try_from(completo.len())?,
            sha256_cliente: Some(calcular_sha256_hex(&completo)),
            politica_conflito: PoliticaConflitoUpload::Falhar,
            agora_s: AGORA_BASE,
        },
    )
    .await?;
    let upload_id = sess.upload_id.as_str();
    let pedido =
        |offset_informado: u64, chunk: &'static [u8], agora_s: i64| PedidoGravarChunkUpload {
            pessoa: "leo",
            aparelho_id: Some("ap_1"),
            upload_id,
            offset_informado,
            chunk,
            agora_s,
        };

    let off1 =
        gravar_chunk_upload(&bancos.nucleo, &armazem, pedido(0, parte1, AGORA_BASE + 1)).await?;

    if let Ok(mut f) = armazem.falhar.lock() {
        *f = true;
    }
    let err = gravar_chunk_upload(
        &bancos.nucleo,
        &armazem,
        pedido(off1, parte2, AGORA_BASE + 2),
    )
    .await
    .err()
    .ok_or("a escrita parcial deve falhar")?;
    assert_eq!(err.codigo, "upload_staging_gravar");

    // Reenvio com o mesmo offset: antes, 409 `upload_offset_conflito` até expirar.
    let off2 = gravar_chunk_upload(
        &bancos.nucleo,
        &armazem,
        pedido(off1, parte2, AGORA_BASE + 3),
    )
    .await?;
    assert_eq!(off2, u64::try_from(completo.len())?);
    assert_eq!(
        armazem.interno.calcular_sha256_completo(upload_id, off2)?,
        calcular_sha256_hex(&completo)
    );
    Ok(())
}
