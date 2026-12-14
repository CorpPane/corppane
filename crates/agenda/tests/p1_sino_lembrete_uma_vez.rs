#![forbid(unsafe_code)]

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicI64, Ordering},
};

use nucleo_agenda::agendados::{
    AvisoSinoAgenda, ConversaAgenda, EntradaAgendarChat, EntradaCriarAgendado, FutAgenda,
    HostAgendados, OpcoesMandarAgendado, PedidoItemAgenda, PessoaAgenda, ResultadoMandarAgendado,
    ServicoAgendados,
};
use nucleo_fundacao::esquema::{ConjuntoBancos, abrir_conjunto_bancos};

type Res = Result<(), Box<dyn std::error::Error>>;

struct HostSinoCaptura {
    seq_item: AtomicI64,
    avisos: Mutex<Vec<AvisoSinoAgenda>>,
}

impl HostSinoCaptura {
    fn novo() -> Arc<Self> {
        Arc::new(Self {
            seq_item: AtomicI64::new(1),
            avisos: Mutex::new(Vec::new()),
        })
    }

    fn avisos(&self) -> Vec<AvisoSinoAgenda> {
        self.avisos.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl HostAgendados for HostSinoCaptura {
    fn criar_item<'a>(
        &'a self,
        _pessoa: &'a PessoaAgenda,
        _pedido: PedidoItemAgenda,
    ) -> FutAgenda<'a, (i64, String)> {
        let id = self.seq_item.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move { Ok((id, format!("Item #{id}"))) })
    }

    fn avisar_sino(&self, aviso: AvisoSinoAgenda) {
        if let Ok(mut g) = self.avisos.lock() {
            g.push(aviso);
        }
    }
}

async fn inserir_pessoa(bancos: &ConjuntoBancos, email: &str) -> Res {
    sqlx::query(
        "INSERT OR REPLACE INTO pessoas (email, nome, usuario, criado_em, visto_em) \
         VALUES (?, 'Leo', 'leo', 1000, 1000)",
    )
    .bind(email)
    .execute(&bancos.nucleo.pool)
    .await?;
    Ok(())
}

async fn inserir_conversa(bancos: &ConjuntoBancos, id: i64, email: &str) -> Res {
    sqlx::query(
        "INSERT INTO conversas \
         (id, email, titulo, agente, sessao, estado, area_trabalho, cwd, criado_em, atualizado_em) \
         VALUES (?, ?, 'Conversa Lembrete', 'claude', 'sessao-1', 'aberta', 'trabalho', '/tmp', 1000, 1000)",
    )
    .bind(id)
    .bind(email)
    .execute(&bancos.nucleo.pool)
    .await?;
    Ok(())
}

fn conversa_agenda(id: i64, email: &str) -> ConversaAgenda {
    ConversaAgenda {
        id,
        email: email.to_owned(),
        estado: "aberta".to_owned(),
        titulo: "Conversa Lembrete".to_owned(),
        area: "trabalho".to_owned(),
        area_trabalho: "trabalho".to_owned(),
        funcionario_id: None,
        agente: "claude".to_owned(),
        sessao: Some("sessao-1".to_owned()),
        cwd: "/tmp".to_owned(),
        orquestrada: false,
    }
}

fn pessoa_chat(email: &str) -> PessoaAgenda {
    PessoaAgenda {
        email: email.to_owned(),
        nome: "Leo".to_owned(),
        usuario: "leo".to_owned(),
        via: "chat".to_owned(),
        eh_ponte: false,
    }
}

fn pessoa_tela(email: &str) -> PessoaAgenda {
    PessoaAgenda {
        email: email.to_owned(),
        nome: "Leo".to_owned(),
        usuario: "leo".to_owned(),
        via: "tela".to_owned(),
        eh_ponte: false,
    }
}

fn pessoa_servidor(email: &str) -> PessoaAgenda {
    PessoaAgenda {
        email: email.to_owned(),
        nome: "Leo".to_owned(),
        usuario: "leo".to_owned(),
        via: "servidor".to_owned(),
        eh_ponte: false,
    }
}

/// Agendado criado (id e hora), no formato que os dois caminhos de criação devolvem.
struct Criado {
    agendado: i64,
    quando: i64,
}

/// Lembrete de uma vez que **a pessoa** deixa pela tela (`origem = 'pessoa'`) pra uma conversa.
async fn criar_lembrete_da_pessoa_na_conversa(
    svc: &ServicoAgendados,
    email: &str,
    conversa: i64,
    texto: &str,
    agora: i64,
) -> Result<Criado, Box<dyn std::error::Error>> {
    let id = svc
        .agendar_pela_tela(
            &pessoa_tela(email),
            &EntradaCriarAgendado {
                texto: texto.to_owned(),
                quando: Some(agora + 600_000),
                repetir: Some(0),
                conversa: Some(conversa),
                ..EntradaCriarAgendado::default()
            },
            "trabalho",
            agora,
        )
        .await?;
    let linha = svc.um_agendado(email, id).await?;
    assert_eq!(linha.origem, "pessoa");
    assert!(!linha.de_agente);
    assert_eq!(linha.conversa_id, Some(conversa));
    Ok(Criado {
        agendado: id,
        quando: linha.quando,
    })
}

#[tokio::test]
async fn lembrete_uma_vez_emite_sino_na_entrega_da_conversa_e_nao_duplica() -> Res {
    let tmp = tempfile::Builder::new().prefix("p1-sino-conv-").tempdir()?;
    let bancos = abrir_conjunto_bancos(tmp.path()).await?;
    let email = "leo@teste.local";
    inserir_pessoa(&bancos, email).await?;
    inserir_conversa(&bancos, 42, email).await?;

    let host = HostSinoCaptura::novo();
    let svc = ServicoAgendados::novo(
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
        host.clone(),
    );
    let agora = 1_800_000_000_000_i64;

    // A pessoa deixa, pela tela, um lembrete de uma vez (sem repetir) pra conversa: não emite
    // sino na criação.
    let criado = criar_lembrete_da_pessoa_na_conversa(
        &svc,
        email,
        42,
        "Conferir backup da madrugada",
        agora,
    )
    .await?;
    assert!(criado.agendado > 0);
    assert!(
        host.avisos().is_empty(),
        "lembrete one-shot não deve avisar na criação"
    );

    // Dispara na hora: entra em `mandando` (ainda aguardando confirmação de entrega).
    let t_disparo = criado.quando + 1_000;
    let res = svc
        .mandar_agendado(
            &pessoa_servidor(email),
            criado.agendado,
            OpcoesMandarAgendado::default(),
            t_disparo,
        )
        .await?;
    assert!(matches!(
        res,
        ResultadoMandarAgendado::Abrir {
            como_pessoa: true,
            de_agente: false,
            ..
        }
    ));
    assert!(
        host.avisos().is_empty(),
        "aviso no sino só deve sair quando o lembrete for entregue e fechado"
    );

    // Confirma entrega (`agendado_mandado`) -> fecha e emite exatamente 1 aviso no sino.
    svc.agendado_mandado(&pessoa_servidor(email), criado.agendado, t_disparo + 500)
        .await?;
    let avisos = host.avisos();
    assert_eq!(avisos.len(), 1, "esperado exatamente 1 aviso no sino");
    assert_eq!(avisos[0].email, email);
    assert!(avisos[0].texto.starts_with("Lembrete: "));
    assert!(avisos[0].texto.contains("Conferir backup da madrugada"));
    assert_eq!(avisos[0].caminho, "/#agendados");
    assert_eq!(
        avisos[0].chave,
        format!("agendado-entregue-{}", criado.agendado)
    );
    assert!(!avisos[0].grave);

    // Segunda chamada de confirmação (ou confirmar_chegada) não pode duplicar o aviso no sino.
    let dup = svc
        .agendado_mandado(&pessoa_servidor(email), criado.agendado, t_disparo + 1_000)
        .await;
    assert!(dup.is_err());
    let chegada_tardia = svc
        .confirmar_chegada(email, criado.agendado, 42, t_disparo + 60_000)
        .await?;
    assert!(!chegada_tardia);
    assert_eq!(
        host.avisos().len(),
        1,
        "aviso do lembrete one-shot nunca pode duplicar"
    );
    Ok(())
}

#[tokio::test]
async fn lembrete_uma_vez_via_caixa_emite_sino_e_recorrente_nao_emite_no_fechar() -> Res {
    let tmp = tempfile::Builder::new()
        .prefix("p1-sino-caixa-")
        .tempdir()?;
    let bancos = abrir_conjunto_bancos(tmp.path()).await?;
    let email = "leo@teste.local";
    inserir_pessoa(&bancos, email).await?;

    let host = HostSinoCaptura::novo();
    let svc = ServicoAgendados::novo(
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
        host.clone(),
    );
    let agora = 1_800_000_000_000_i64;
    let p_tela = pessoa_tela(email);

    // 1) Lembrete one-shot (repetir = 0) via Caixa: emite 1 aviso ao fechar.
    let one_shot_id = svc
        .agendar_pela_tela(
            &p_tela,
            &EntradaCriarAgendado {
                texto: "Revisar faturas da semana".to_owned(),
                quando: Some(agora + 600_000),
                repetir: Some(0),
                area_trabalho: Some("trabalho".to_owned()),
                ..EntradaCriarAgendado::default()
            },
            "trabalho",
            agora,
        )
        .await?;
    let one_shot = svc.um_agendado(email, one_shot_id).await?;
    assert!(host.avisos().is_empty());

    let r1 = svc
        .mandar_agendado(
            &pessoa_servidor(email),
            one_shot.id,
            OpcoesMandarAgendado::default(),
            one_shot.quando + 1_000,
        )
        .await?;
    assert!(matches!(r1, ResultadoMandarAgendado::Caixa { .. }));
    assert_eq!(host.avisos().len(), 1);
    assert_eq!(
        host.avisos()[0].chave,
        format!("agendado-entregue-{}", one_shot.id)
    );

    // 2) Série recorrente (repetir = 60 min) via Caixa: entregar ocorrência não emite aviso one-shot.
    let serie_id = svc
        .agendar_pela_tela(
            &p_tela,
            &EntradaCriarAgendado {
                texto: "Checar fila horária".to_owned(),
                quando: Some(agora + 600_000),
                repetir: Some(60),
                area_trabalho: Some("trabalho".to_owned()),
                ..EntradaCriarAgendado::default()
            },
            "trabalho",
            agora,
        )
        .await?;
    let serie = svc.um_agendado(email, serie_id).await?;
    let r2 = svc
        .mandar_agendado(
            &pessoa_servidor(email),
            serie.id,
            OpcoesMandarAgendado::default(),
            serie.quando + 1_000,
        )
        .await?;
    assert!(matches!(r2, ResultadoMandarAgendado::Caixa { .. }));
    assert_eq!(
        host.avisos().len(),
        1,
        "série recorrente não deve disparar aviso de lembrete one-shot"
    );
    Ok(())
}

#[tokio::test]
async fn lembrete_uma_vez_confirmado_por_transcricao_emite_sino_uma_vez() -> Res {
    let tmp = tempfile::Builder::new().prefix("p1-sino-conf-").tempdir()?;
    let bancos = abrir_conjunto_bancos(tmp.path()).await?;
    let email = "leo@teste.local";
    inserir_pessoa(&bancos, email).await?;
    inserir_conversa(&bancos, 77, email).await?;

    let host = HostSinoCaptura::novo();
    let svc = ServicoAgendados::novo(
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
        host.clone(),
    );
    let agora = 1_800_000_000_000_i64;

    let criado = criar_lembrete_da_pessoa_na_conversa(
        &svc,
        email,
        77,
        "Avisar sobre janela de manutenção",
        agora,
    )
    .await?;

    let t_disparo = criado.quando + 1_000;
    let _ = svc
        .mandar_agendado(
            &pessoa_servidor(email),
            criado.agendado,
            OpcoesMandarAgendado::default(),
            t_disparo,
        )
        .await?;

    // Confirma via `confirmar_chegada` (> 30s após o envio): emite 1 aviso e nunca duplica.
    let ok1 = svc
        .confirmar_chegada(email, criado.agendado, 77, t_disparo + 45_000)
        .await?;
    assert!(ok1);
    let ok2 = svc
        .confirmar_chegada(email, criado.agendado, 77, t_disparo + 90_000)
        .await?;
    assert!(!ok2);
    assert_eq!(host.avisos().len(), 1);
    assert_eq!(
        host.avisos()[0].chave,
        format!("agendado-entregue-{}", criado.agendado)
    );
    Ok(())
}

/// R2 (baixo): o agendado de uma vez que **o agente** deixa pra si mesmo
/// (`origem = 'agente'`) é relógio de trabalho dele. Nenhum dos três caminhos que fecham a
/// entrega (confirmação do passo, confirmação pela transcrição e a Caixa) toca o sino da pessoa.
#[tokio::test]
async fn agendado_de_uma_vez_do_proprio_agente_nao_toca_o_sino() -> Res {
    let tmp = tempfile::Builder::new()
        .prefix("p1-sino-agente-")
        .tempdir()?;
    let bancos = abrir_conjunto_bancos(tmp.path()).await?;
    let email = "leo@teste.local";
    inserir_pessoa(&bancos, email).await?;
    inserir_conversa(&bancos, 42, email).await?;
    let conv42 = conversa_agenda(42, email);

    let host = HostSinoCaptura::novo();
    let svc = ServicoAgendados::novo(
        bancos.nucleo.pool.clone(),
        bancos.eventos.pool.clone(),
        host.clone(),
    );
    let agora = 1_800_000_000_000_i64;

    // 1) Pelo chat (`orq_agendar`), fechado pela confirmação do passo.
    let a1 = svc
        .agendar_pelo_chat(
            &pessoa_chat(email),
            &conv42,
            &EntradaAgendarChat {
                texto: Some("Conferir o deploy que acabei de fazer".to_owned()),
                em: Some("10min".to_owned()),
                ..EntradaAgendarChat::default()
            },
            agora,
        )
        .await?;
    let linha1 = svc.um_agendado(email, a1.agendado).await?;
    assert_eq!(linha1.origem, "agente");
    assert!(linha1.de_agente);
    assert_eq!(linha1.repetir, 0);
    let t1 = a1.quando + 1_000;
    let r1 = svc
        .mandar_agendado(
            &pessoa_servidor(email),
            a1.agendado,
            OpcoesMandarAgendado::default(),
            t1,
        )
        .await?;
    assert!(matches!(
        r1,
        ResultadoMandarAgendado::Abrir {
            como_pessoa: false,
            de_agente: true,
            ..
        }
    ));
    svc.agendado_mandado(&pessoa_servidor(email), a1.agendado, t1 + 500)
        .await?;
    assert_eq!(svc.um_agendado(email, a1.agendado).await?.estado, "mandado");

    // 2) Pelo chat, fechado pela confirmação da transcrição.
    let a2 = svc
        .agendar_pelo_chat(
            &pessoa_chat(email),
            &conv42,
            &EntradaAgendarChat {
                texto: Some("Olhar a fila de novo".to_owned()),
                em: Some("20min".to_owned()),
                ..EntradaAgendarChat::default()
            },
            agora,
        )
        .await?;
    let t2 = a2.quando + 1_000;
    let _ = svc
        .mandar_agendado(
            &pessoa_servidor(email),
            a2.agendado,
            OpcoesMandarAgendado::default(),
            t2,
        )
        .await?;
    assert!(
        svc.confirmar_chegada(email, a2.agendado, 42, t2 + 45_000)
            .await?
    );
    assert_eq!(svc.um_agendado(email, a2.agendado).await?.estado, "mandado");

    // 3) Sem conversa (Caixa), criado por quem não é a pessoa na tela com login.
    let a3 = svc
        .agendar_pela_tela(
            &pessoa_servidor(email),
            &EntradaCriarAgendado {
                texto: "Rodar a conferência da noite".to_owned(),
                quando: Some(agora + 600_000),
                repetir: Some(0),
                area_trabalho: Some("trabalho".to_owned()),
                ..EntradaCriarAgendado::default()
            },
            "trabalho",
            agora,
        )
        .await?;
    let linha3 = svc.um_agendado(email, a3).await?;
    assert!(linha3.de_agente);
    let r3 = svc
        .mandar_agendado(
            &pessoa_servidor(email),
            a3,
            OpcoesMandarAgendado::default(),
            linha3.quando + 1_000,
        )
        .await?;
    assert!(matches!(
        r3,
        ResultadoMandarAgendado::Caixa {
            de_agente: true,
            ..
        }
    ));
    assert_eq!(svc.um_agendado(email, a3).await?.estado, "mandado");

    assert!(
        host.avisos().is_empty(),
        "agendado de uma vez do próprio agente não toca o sino: {:?}",
        host.avisos()
    );

    // Controle: no mesmo serviço, o lembrete que a pessoa deixa segue tocando, uma vez.
    let da_pessoa =
        criar_lembrete_da_pessoa_na_conversa(&svc, email, 42, "Ligar pro contador", agora).await?;
    let t4 = da_pessoa.quando + 1_000;
    let _ = svc
        .mandar_agendado(
            &pessoa_servidor(email),
            da_pessoa.agendado,
            OpcoesMandarAgendado::default(),
            t4,
        )
        .await?;
    svc.agendado_mandado(&pessoa_servidor(email), da_pessoa.agendado, t4 + 500)
        .await?;
    let avisos = host.avisos();
    assert_eq!(avisos.len(), 1, "{avisos:?}");
    assert_eq!(
        avisos[0].chave,
        format!("agendado-entregue-{}", da_pessoa.agendado)
    );
    Ok(())
}
