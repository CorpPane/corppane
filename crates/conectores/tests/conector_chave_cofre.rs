//! F8 (migração 085): o conector usa a chave do cofre ligada a ele. O valor que vale na chamada é
//! observado pelo redator da sessão (que é montado com os mesmos segredos da chamada).

use std::sync::Arc;

use nucleo_arquivos_eventos::c5::PapelConta;
use nucleo_arquivos_eventos::c5::arquivos_e_previas::ContextoAutorizacaoC5;
use nucleo_arquivos_eventos::c5::repositorio::{
    EscopoChaveC5, ModeloItemCofre, PedidoSalvarChave, RepositorioC5, TipoItemCofre, UsoItemCofre,
};
use nucleo_conectores::conectores::{
    ConversaConector, EntradaDefinirUso, EntradaSalvarConector, EntradaSegredoConector,
    PessoaConector, ServicoConectores,
};
use nucleo_conectores::conectores_catalogo::OndeSegredo;
use nucleo_conectores::mcp_cliente::{ClienteMcp, OpcoesClienteMcp};
use nucleo_fundacao::cofre::Cofre;
use nucleo_fundacao::esquema::abrir_conjunto_bancos;

type Res = Result<(), Box<dyn std::error::Error>>;

const MESTRA: &str = "chave-mestra-de-teste-conector-chave-com-mais-de-32";
/// Valores de teste, sem relação com credencial alguma.
const NO_CONECTOR: &str = "valor-antigo-guardado-no-conector-123";
const NO_COFRE: &str = "valor-novo-guardado-no-cofre-456789";

#[tokio::test]
async fn conector_passa_a_usar_a_chave_do_cofre_ligada_a_ele() -> Res {
    let tmp = tempfile::tempdir()?;
    let conj = abrir_conjunto_bancos(&tmp.path().join("bancos")).await?;
    let cofre = Arc::new(Cofre::novo(MESTRA));
    let svc = ServicoConectores::novo(
        conj.nucleo.pool.clone(),
        conj.eventos.pool.clone(),
        None,
        Arc::clone(&cofre),
        Arc::new(ClienteMcp::novo(OpcoesClienteMcp::default())),
        Vec::new(),
        None,
        None,
    );
    let adm = PessoaConector {
        email: "adm@exemplo.invalid".into(),
        nome: "Adm".into(),
        via: "tela".into(),
    };
    let t0 = 1_800_000_000_000i64;
    let salvo = svc
        .salvar(
            &adm,
            &EntradaSalvarConector {
                slug: "docs".into(),
                nome: "Docs".into(),
                url: "https://docs.exemplo.com/mcp".into(),
                segredos: Some(vec![EntradaSegredoConector::novo(
                    "cabecalho",
                    "Authorization",
                    Some(format!("Bearer {NO_CONECTOR}")),
                )]),
                ..EntradaSalvarConector::default()
            },
            t0,
        )
        .await?;
    svc.definir_uso(
        &adm,
        salvo.id,
        &EntradaDefinirUso {
            funcionario_id: 0,
            nivel: "leitura".into(),
            permitidas: Vec::new(),
        },
        t0,
    )
    .await?;
    let conv = ConversaConector {
        id: 1,
        email: adm.email.clone(),
        funcionario_id: None,
        agente: "claude".into(),
        sessao: Some("s1".into()),
        cwd: "/srv".into(),
    };

    // Chave do time no cofre, gravada pelo repositório (valor cifrado de verdade).
    sqlx::query(
        "INSERT INTO cofres_externos (id, nome, provedor, escopo, dono_pessoa, criado_por, \
         criado_em, atualizado_em, etag) VALUES ('cofre-time', 'T', 'local_hkdf', 'time', NULL, \
         'adm', 1, 1, 'e')",
    )
    .execute(&conj.nucleo.pool)
    .await?;
    let repo = RepositorioC5::novo(conj.nucleo.pool.clone(), conj.eventos.pool.clone());
    let chave = repo
        .salvar_chave_cofre(
            &ContextoAutorizacaoC5::admin_valido(true),
            "adm",
            false,
            &cofre,
            &PedidoSalvarChave {
                nome: "DOCS_TOKEN".into(),
                escopo: EscopoChaveC5::Time,
                dono_ou_app_id: None,
                cofre_id: "cofre-time".into(),
                valor: format!("Bearer {NO_COFRE}"),
                servico: "docs".into(),
                finalidade: "conector".into(),
                expira_em: None,
            },
            1_800_000_000,
        )
        .await?;

    // Sem `conector:docs` nos alvos da chave, ligar é recusado.
    let r = svc
        .ligar_chave(
            &adm,
            salvo.id,
            OndeSegredo::Cabecalho,
            "Authorization",
            &chave.id,
            t0,
        )
        .await;
    assert_eq!(r.map_err(|e| e.status), Err(409));

    repo.definir_modelo_item(
        "adm",
        PapelConta::Administrador,
        &chave.id,
        &ModeloItemCofre {
            tipo: TipoItemCofre::Api,
            uso: UsoItemCofre::Intermediado,
            alvos: vec!["conector:docs".into()],
            area_id: None,
        },
        1_800_000_000,
    )
    .await?;
    svc.ligar_chave(
        &adm,
        salvo.id,
        OndeSegredo::Cabecalho,
        "Authorization",
        &chave.id,
        t0,
    )
    .await?;
    let ligadas = svc.chaves_ligadas().await?;
    assert_eq!(
        ligadas.get(&salvo.id).cloned().unwrap_or_default(),
        vec![(
            "cabecalho".to_owned(),
            "Authorization".to_owned(),
            "DOCS_TOKEN".to_owned()
        )]
    );

    // Na chamada vale o valor do cofre, no lugar do guardado no conector.
    let r = svc.redator_da_conversa(&conv).await;
    let texto = format!("a {NO_COFRE} b {NO_CONECTOR} c");
    let saida = r.redigir_texto_cow(&texto);
    assert!(!saida.contains(NO_COFRE), "{saida}");
    assert!(
        saida.contains(NO_CONECTOR),
        "o antigo saiu da chamada: {saida}"
    );

    // Soltar volta ao guardado no conector.
    assert!(
        svc.soltar_chave(salvo.id, OndeSegredo::Cabecalho, "Authorization")
            .await?
    );
    let r = svc.redator_da_conversa(&conv).await;
    let saida = r.redigir_texto_cow(&texto);
    assert!(
        saida.contains(NO_COFRE) && !saida.contains(NO_CONECTOR),
        "{saida}"
    );

    conj.fechar().await;
    Ok(())
}
