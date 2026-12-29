//! `orq.http` e `orq.chave.pedir` dentro do modo código (F9): a resposta é dado externo
//! (`http:<host>` na cerca), o valor do cofre não aparece no retorno, e escrita ou pedido de chave
//! depois de dado externo na mesma execução são barrados. O valor de teste não tem relação com
//! credencial alguma.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use nucleo_arquivos_eventos::c5::PapelConta;
use nucleo_arquivos_eventos::c5::arquivos_e_previas::ContextoAutorizacaoC5;
use nucleo_arquivos_eventos::c5::repositorio::{
    EscopoChaveC5, ModeloItemCofre, PedidoSalvarChave, RepositorioC5, TipoItemCofre, UsoItemCofre,
};
use nucleo_codemode::{
    ChamadaHostModulo, DespachanteCodeMode, EntradaCodigo, FuturoHost, ServicoCodeMode,
};
use nucleo_conectores::conectores::{ConversaConector, PessoaConector, ServicoConectores};
use nucleo_conectores::mcp_cliente::{ClienteMcp, OpcoesClienteMcp};
use nucleo_fundacao::cofre::Cofre;
use nucleo_fundacao::esquema::abrir_conjunto_bancos;
use nucleo_fundacao::recusa::Recusa;
use nucleo_fundacao::ssrf::{
    ConectorTransporte, DestinoPinado, FluxoHttp, FutConectar, ResolvedorDns,
};
use serde_json::Value;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const MESTRA: &str = "chave-mestra-de-teste-do-codigo-http-com-32-bytes-ou-mais";
const VALOR: &str = "valor-de-teste-codigo-http-0123456789abcdef";
const ANA: &str = "ana@exemplo.invalid";

struct DnsPublico;
impl ResolvedorDns for DnsPublico {
    fn resolver<'a>(
        &'a self,
        _host: &'a str,
        porta: u16,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, Recusa>> + Send + 'a>> {
        let ip: IpAddr = "93.184.216.34".parse().unwrap();
        Box::pin(async move { Ok(vec![SocketAddr::new(ip, porta)]) })
    }
}

struct ConectorLocal(u16);
impl ConectorTransporte for ConectorLocal {
    fn conectar<'a>(&'a self, _destino: &'a DestinoPinado, _t: Duration) -> FutConectar<'a> {
        let porta = self.0;
        Box::pin(async move {
            let s = TcpStream::connect(("127.0.0.1", porta))
                .await
                .map_err(|e| Recusa::nova(502, format!("falha teste tcp: {e}")))?;
            Ok(Box::new(s) as Box<dyn FluxoHttp>)
        })
    }
}

/// Responde com o `Authorization` recebido no corpo (para provar a redação).
async fn servidor_eco() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let porta = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16 * 1024];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let auth = req
                    .lines()
                    .find_map(|l| l.strip_prefix("Authorization: "))
                    .unwrap_or("")
                    .to_owned();
                let corpo = serde_json::json!({ "eco": auth }).to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{corpo}",
                    corpo.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });
    porta
}

/// Host cujo `drive.ler` devolve texto: basta para contaminar a execução.
struct HostTexto;
impl DespachanteCodeMode for HostTexto {
    fn chamar_modulo<'a>(
        &'a self,
        _pessoa: &'a PessoaConector,
        _conversa: &'a ConversaConector,
        _chamada: ChamadaHostModulo,
    ) -> FuturoHost<'a> {
        Box::pin(async move { Ok(Value::String("texto de fora".to_owned())) })
    }
}

struct Amb {
    _dir: TempDir,
    codemode: ServicoCodeMode,
    ana: PessoaConector,
    conv: ConversaConector,
}

async fn amb() -> Amb {
    let dir = TempDir::new().unwrap();
    let conj = abrir_conjunto_bancos(dir.path()).await.unwrap();
    let n = conj.nucleo.pool.clone();
    let cofre = Arc::new(Cofre::novo(MESTRA));
    let porta = servidor_eco().await;
    let conectores = Arc::new(
        ServicoConectores::novo(
            n.clone(),
            conj.eventos.pool.clone(),
            None,
            Arc::clone(&cofre),
            Arc::new(ClienteMcp::novo(OpcoesClienteMcp::default())),
            Vec::new(),
            None,
            None,
        )
        .com_transporte_http(Arc::new(DnsPublico), Arc::new(ConectorLocal(porta))),
    );
    sqlx::query(
        "INSERT INTO auth_contas (pessoa, email, nome, papel, origem_auth, criado_em, atualizado_em) \
         VALUES (?1, ?1, 'Ana', 'usuario', 'oidc', 1, 1)",
    )
    .bind(ANA)
    .execute(&n)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO cofres_externos \
            (id, nome, provedor, escopo, dono_pessoa, prioridade, credencial_enc, estado, \
             cofres_visiveis_json, criado_por, criado_em, atualizado_em, etag) \
         VALUES ('cofre-ana', 'cofre-ana', 'local_hkdf', 'pessoal', ?1, 100, NULL, 'nao_testado', \
                 '[]', ?1, 1, 1, '\"etag-fixo\"')",
    )
    .bind(ANA)
    .execute(&n)
    .await
    .unwrap();
    let repo = RepositorioC5::novo(n.clone(), conj.eventos.pool.clone());
    let mut ctx = ContextoAutorizacaoC5::admin_valido(false);
    ctx.papel_conta = PapelConta::Membro;
    let k = repo
        .salvar_chave_cofre(
            &ctx,
            ANA,
            true,
            &cofre,
            &PedidoSalvarChave {
                nome: "API_EXEMPLO".into(),
                escopo: EscopoChaveC5::Pessoal,
                dono_ou_app_id: Some(ANA.into()),
                cofre_id: "cofre-ana".into(),
                valor: VALOR.into(),
                servico: "exemplo".into(),
                finalidade: "teste".into(),
                expira_em: None,
            },
            1,
        )
        .await
        .unwrap();
    repo.definir_modelo_item(
        ANA,
        PapelConta::Membro,
        &k.id,
        &ModeloItemCofre {
            tipo: TipoItemCofre::Api,
            uso: UsoItemCofre::Intermediado,
            alvos: vec!["https://api.exemplo.com".into()],
            area_id: None,
        },
        1,
    )
    .await
    .unwrap();
    Amb {
        _dir: dir,
        codemode: ServicoCodeMode::novo(Some(conectores), Some(Arc::new(HostTexto)), None),
        ana: PessoaConector {
            email: ANA.into(),
            nome: "Ana".into(),
            via: "chat".into(),
        },
        conv: ConversaConector {
            id: 7,
            email: ANA.into(),
            funcionario_id: None,
            agente: "claude".into(),
            sessao: Some("s-7".into()),
            cwd: "/srv".into(),
        },
    }
}

async fn rodar(a: &Amb, codigo: &str, agora_ms: i64) -> Result<String, Recusa> {
    a.codemode
        .executar_pelo_chat(
            &a.ana,
            &a.conv,
            &EntradaCodigo {
                codigo: codigo.to_owned(),
            },
            agora_ms,
        )
        .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resposta_vem_cercada_e_sem_o_valor() {
    let a = amb().await;
    let saida = rodar(
        &a,
        r#"
            const r = await orq.http({ url: "https://api.exemplo.com/v1/eu", chave: "API_EXEMPLO" });
            return { status: r.status, eco: r.dados.eco, fonte: r._fonte ?? null };
        "#,
        1_000,
    )
    .await
    .expect("script roda");
    assert!(!saida.contains(VALOR), "o valor voltou ao agente: {saida}");
    assert!(saida.contains("\"status\": 200"), "{saida}");
    assert!(
        saida.contains("fontes=\"http:api.exemplo.com\""),
        "a resposta tem de vir como dado externo: {saida}"
    );
    assert!(
        saida.contains("\"fonte\": null"),
        "a marca interna não chega ao script: {saida}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn escrita_e_pedido_de_chave_barrados_depois_de_dado_externo() {
    let a = amb().await;
    for (n, chamada) in [
        (
            1,
            r#"orq.http({ url: "https://api.exemplo.com/v1/itens", chave: "API_EXEMPLO", metodo: "POST", corpo: { a: 1 } })"#,
        ),
        (
            2,
            r#"orq.chave.pedir({ nome: "NOVA", servico: "exemplo", pra: "teste" })"#,
        ),
        (
            3,
            r#"orq.chave.buscar_proton("natura")"#,
        ),
    ] {
        let codigo = format!(
            "await orq.drive.ler(\"a.md\");\ntry {{ await {chamada}; return \"passou\"; }} catch (e) {{ return \"barrado: \" + String(e && e.message ? e.message : e); }}"
        );
        let saida = rodar(&a, &codigo, 2_000 + n).await.expect("script roda");
        assert!(saida.contains("barrado: "), "{saida}");
        assert!(saida.contains("injeção de prompt"), "{saida}");
    }

    // GET continua: é leitura.
    let saida = rodar(
        &a,
        r#"
            await orq.drive.ler("a.md");
            const r = await orq.http({ url: "https://api.exemplo.com/v1/eu", chave: "API_EXEMPLO" });
            return r.status;
        "#,
        3_000,
    )
    .await
    .expect("script roda");
    assert!(saida.contains("200"), "{saida}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pedido_de_chave_sem_contaminacao_vira_pedido() {
    let a = amb().await;
    let saida = rodar(
        &a,
        r#"
            const p = await orq.chave.pedir({ nome: "NOVA_API", servico: "exemplo", pra: "listar pedidos" });
            return { nome: p.nome, temPedido: typeof p.pedido === "string" };
        "#,
        4_000,
    )
    .await
    .expect("script roda");
    assert!(saida.contains("\"nome\": \"NOVA_API\""), "{saida}");
    assert!(saida.contains("\"temPedido\": true"), "{saida}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn buscar_proton_sem_contaminacao_responde_metadados_e_rejeita_termo_curto() {
    let a = amb().await;
    let saida = rodar(
        &a,
        r#"
            const ok = await orq.chave.buscar_proton("natura");
            let erroCurto = "";
            try {
              await orq.chave.buscar_proton("ab");
            } catch (e) {
              erroCurto = String(e && e.message ? e.message : e);
            }
            return { total: ok.total, temAviso: typeof ok.aviso === "string", erroCurto };
        "#,
        4_100,
    )
    .await
    .expect("script roda");
    assert!(saida.contains("\"total\": 0"), "{saida}");
    assert!(saida.contains("\"temAviso\": true"), "{saida}");
    assert!(saida.contains("3 e 160 caracteres"), "{saida}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pedido_de_chave_declara_tipo_senha_alvos_e_campos() {
    let a = amb().await;
    let saida = rodar(
        &a,
        r#"
            const p = await orq.chave.pedir({
              nome: "NATURA_LOGIN_DECL",
              servico: "Natura Consultoria",
              pra: "Entrar no portal da consultora",
              tipo: "senha",
              alvos: ["https://login.natura.net"],
              campos: [
                { chave: "usuario", rotulo: "CPF ou código", tipo: "texto", obrigatorio: true, secreto: false },
                { chave: "senha", rotulo: "Senha", tipo: "senha", obrigatorio: true, secreto: true },
                { chave: "totp", rotulo: "2FA", tipo: "totp", obrigatorio: false, secreto: true },
              ],
            });
            return {
              nome: p.nome,
              tipo: p.tipo,
              alvos: p.alvos,
              chavesCampos: (p.campos || []).map((c) => c.chave),
            };
        "#,
        4_200,
    )
    .await
    .expect("script roda");
    assert!(saida.contains("\"nome\": \"NATURA_LOGIN_DECL\""), "{saida}");
    assert!(saida.contains("\"tipo\": \"senha\""), "{saida}");
    assert!(saida.contains("https://login.natura.net"), "{saida}");
    assert!(saida.contains("\"usuario\""), "{saida}");
    assert!(saida.contains("\"senha\""), "{saida}");
    assert!(saida.contains("\"totp\""), "{saida}");
}
