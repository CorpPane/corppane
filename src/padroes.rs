//! Valores padrão que a especificação deixou para quem implementa.
//!
//! Cada valor tem o porquê em `docs/contrato.md`, seção 9. Todos são
//! configuráveis no arquivo de configuração local do motor. O servidor não
//! muda nenhum deles: limite que protege a máquina não é do servidor.
//!
//! Requisitos: M-15, M-27, M-34, M-72, M-74, M-75, M-4, M-8, M-9, M-35,
//! M-36, M-80.

use std::time::Duration;

const MIB: u64 = 1024 * 1024;

/// M-27: prazo de um pedido de permissão (padrão fixado pela especificação).
pub const PRAZO_PERMISSAO: Duration = Duration::from_secs(15 * 60);

/// M-75: teto de pedidos de permissão por turno.
pub const TETO_PEDIDOS_PERMISSAO_POR_TURNO: u32 = 50;

/// M-74: prazo entre o cancelamento do turno e o encerramento do grupo de
/// processos da sessão, quando o agente não para.
pub const PRAZO_PARADA_APOS_CANCELAR: Duration = Duration::from_secs(5);

/// M-15: janela em que as chaves de idempotência são lembradas.
pub const JANELA_IDEMPOTENCIA: Duration = Duration::from_secs(7 * 24 * 3600);

/// ADR-001, ponte do lado do agente (`motor ponte-mcp`): quanto insistir em
/// religar depois que o motor sai. As trocas de versão medidas em dezembro de
/// 2026 deixaram o soquete fora por até 3 min 23 s.
pub const PRAZO_RELIGAR_PONTE: Duration = Duration::from_secs(15 * 60);
/// Primeira espera entre as tentativas de religar a ponte; dobra até o teto.
pub const ESPERA_INICIAL_RELIGAR_PONTE: Duration = Duration::from_millis(250);
pub const ESPERA_TETO_RELIGAR_PONTE: Duration = Duration::from_secs(3);
/// Quanto uma `tools/call` espera a ponte voltar antes do erro. Fica abaixo do
/// menor prazo de chamada conhecido entre os agentes (60 s): passado o prazo
/// dele, o agente repetiria o pedido com o primeiro ainda guardado, e os dois
/// sairiam na volta.
pub const PRAZO_CHAMADA_SEM_PONTE: Duration = Duration::from_secs(40);
/// Quanto esperar a resposta do `initialize` refeito: acima do prazo do motor
/// com o servidor de ferramentas (10 s para ligar e 60 s para responder).
pub const PRAZO_REFAZER_INICIO_PONTE: Duration = Duration::from_secs(75);
/// Lado do motor: espera antes de pedir de novo a credencial que falhou com o nó
/// conectado; dobra até o teto. O teto fica abaixo de `PRAZO_CHAMADA_SEM_PONTE`:
/// a chamada guardada do lado do agente ainda pega uma tentativa.
pub const ESPERA_INICIAL_RELIGAR_MCP: Duration = Duration::from_secs(5);
pub const ESPERA_TETO_RELIGAR_MCP: Duration = Duration::from_secs(30);

/// M-72, degrau 1: com tanto evento sem confirmação, turno novo não começa.
pub const DEGRAU1_EVENTOS: u64 = 50_000;
/// M-72, degrau 1, em bytes.
pub const DEGRAU1_BYTES: u64 = 64 * MIB;
/// M-72, degrau 2: deixa de gravar pedaço de texto e grava `lacuna`.
pub const DEGRAU2_EVENTOS: u64 = 250_000;
/// M-72, degrau 2, em bytes.
pub const DEGRAU2_BYTES: u64 = 256 * MIB;
/// M-34: teto do registro de eventos em disco (confirmados e não).
pub const TETO_REGISTRO_EVENTOS_BYTES: u64 = 1024 * MIB;
/// M-34: teto de eventos **já confirmados** retidos em disco (mantém histórico local
/// recente sem deixar o arquivo redb crescer até 1 GiB em operação normal conectada).
pub const TETO_REGISTRO_CONFIRMADOS_BYTES: u64 = 64 * MIB;
/// M-36: teto total acumulado na tabela `saidas` (FIFO com histerese de 75%).
pub const TETO_SAIDAS_TOTAL_BYTES: u64 = 64 * MIB;
/// M-72: espaço livre mínimo no disco; abaixo disso vale o degrau 2.
pub const RESERVA_DISCO_BYTES: u64 = 256 * MIB;

/// M-4: validade da credencial de conexão.
pub const VALIDADE_CREDENCIAL_CONEXAO: Duration = Duration::from_secs(600);
/// M-80: validade da credencial de servidor de ferramentas.
pub const VALIDADE_CREDENCIAL_FERRAMENTAS: Duration = Duration::from_secs(600);

/// M-8: espera inicial, teto e variação da reconexão.
pub const RECONEXAO_INICIAL: Duration = Duration::from_secs(1);
pub const RECONEXAO_TETO: Duration = Duration::from_secs(300);
pub const RECONEXAO_VARIACAO_PERCENTUAL: u32 = 20;

/// M-24: tempo sem atividade até a sessão dormir.
pub const DORMIR_APOS: Duration = Duration::from_secs(30 * 60);

/// M-9: intervalo do sinal de vida (só com conexão de pé).
pub const SINAL_DE_VIDA: Duration = Duration::from_secs(30);

/// Tamanho máximo de uma mensagem do contrato.
pub const TETO_MENSAGEM_BYTES: u64 = 16 * MIB;
/// M-35: teto de uma mudança comparada num evento.
pub const TETO_MUDANCA_BYTES: u64 = 256 * 1024;
/// M-36: tamanho da cauda de saída de comando nos eventos.
pub const CAUDA_SAIDA_BYTES: u64 = 16 * 1024;
/// M-36: saída completa guardada por chamada (para `sessao.historico`).
pub const TETO_SAIDA_GUARDADA_BYTES: u64 = 8 * MIB;

/// M-72, disco cheio: de quanto em quanto tempo o motor tenta reabrir o
/// armazenamento e gravar o `erro` `no.armazenamento_cheio`.
pub const INTERVALO_DISCO_CHEIO: Duration = Duration::from_secs(2);
/// ADR-001: teto da espera entre as tentativas de regravar o estado de uma
/// sessão em modo anfitrião depois de uma gravação que falhou (dobra a cada
/// tentativa). Não vale com o disco cheio: aí quem volta a gravar é o vigia.
pub const REGRAVAR_MAX: Duration = Duration::from_secs(60);

/// CONV-16, 17: teto de itens enfileirados por sessão.
pub const TETO_FILA_SESSAO: usize = 64;

/// CONV-16, 17: anti-starvation — máximo de itens prioritários consecutivos
/// antes de promover um item `normal` pendente.
pub const MAX_FUROS_CONSECUTIVOS: u32 = 3;

/// CONV-50: prazo padrão para resposta de uma pergunta estruturada de formulário.
pub const PRAZO_PERGUNTA: Duration = Duration::from_secs(15 * 60);

/// CONV-50: máximo de perguntas estruturadas pendentes ao mesmo tempo numa
/// sessão. A que passa disso é recusada com um `aviso` (`teto_atingido`).
pub const TETO_PERGUNTAS_PENDENTES: usize = 16;

/// CONV-88: teto duro de trabalho em 2º plano (6 horas).
pub const TETO_SEGUNDO_PLANO: Duration =
    Duration::from_secs(crate::contrato::TETO_SEGUNDO_PLANO_SEGS);

/// SEG-06: hierarquia explícita de `oom_score_adj` no Linux.
/// Motor base mantém `0` ou menor; agente recebe ajuste intermediário positivo;
/// filhos/comandos/builds disparados pelo agente recebem ajuste maior para
/// serem encerrados primeiro sob pressão de memória.
pub const OOM_ADJ_MOTOR_MAX: i32 = 0;
pub const OOM_ADJ_AGENTE: i32 = 200;
pub const OOM_ADJ_FILHO_COMANDO: i32 = 600;

/// `nice` do agente e de tudo o que ele abre. O motor e o anfitrião ficam em 0: com as conversas
/// enchendo a CPU da unidade, quem espera é o comando da conversa, não a resposta ao servidor.
/// Com a cota de 4 núcleos cheia por 64 linhas a 100%, 5 deixa 0,29 núcleo ao motor e 10 deixa 0,55;
/// em produção ele pediu até 0,34 (janelas de meio segundo, 27/12/2026).
pub const NICE_AGENTE: i32 = 10;

/// REC-23: retenção longa de histórico (10 anos = 3.650 dias).
pub const RETENCAO_HISTORICO_DIAS: u32 = 3650;

/// REC-23 (revisão 02/12/2026, /): janela padrão de auto-compactação ativa
/// (400 mil tokens; antes 300k em 30/11), equilibrando fôlego em tarefas longas com controle de
/// custo abaixo da faixa 800k–980k, sem desligar a compactação.
pub const JANELA_AUTO_COMPACTACAO_TOKENS: u64 = 400_000;

/// ADR-001: anfitrião persistente por sessão ligado por padrão no Linux.
pub const ANFITRIAO_PERSISTENTE: bool = true;

/// ADR-001: teto padrão, mínimo e máximo de bytes **não confirmados** no diário `0600` do anfitrião.
pub const TETO_DIARIO_ANFITRIAO_BYTES: u64 = 64 * MIB;
pub const TETO_DIARIO_ANFITRIAO_MIN_BYTES: u64 = MIB;
pub const TETO_DIARIO_ANFITRIAO_MAX_BYTES: u64 = 256 * MIB;

/// ADR-001: prazo máximo que um anfitrião ocioso sem controlador (sem turno em
/// andamento e sem permissão pendente) aguarda antes de encerrar sozinho e liberar RAM.
pub const PRAZO_ORFAO_ANFITRIAO: Duration = Duration::from_secs(600);
pub const PRAZO_ORFAO_ANFITRIAO_MIN: Duration = Duration::from_secs(1);
pub const PRAZO_ORFAO_ANFITRIAO_MAX: Duration = Duration::from_secs(24 * 3600);

/// ADR-002: validade padrão e teto duro do lease de visualização (`sessao.presenca`).
pub const PRAZO_PRESENCA: Duration = Duration::from_secs(30);
pub const TETO_PRAZO_PRESENCA: Duration = Duration::from_secs(120);

/// C10-08.2: prazo máximo de espera na fila de partida serializada por perfil.
pub const PRAZO_PARTIDA_PERFIL: Duration = Duration::from_secs(60);

/// C10-17.4: tetos padrão e máximo de bytes e arquivos por importação de perfil.
pub const TETO_IMPORTACAO_BYTES: u64 = 1024 * MIB;
pub const TETO_IMPORTACAO_BYTES_MAX: u64 = 8 * 1024 * MIB;
pub const TETO_IMPORTACAO_ARQUIVOS: u64 = 100_000;
pub const TETO_IMPORTACAO_ARQUIVOS_MAX: u64 = 1_000_000;

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn degraus_em_ordem() {
        const {
            assert!(DEGRAU1_EVENTOS < DEGRAU2_EVENTOS);
            assert!(DEGRAU1_BYTES < DEGRAU2_BYTES);
            assert!(DEGRAU2_BYTES < TETO_REGISTRO_EVENTOS_BYTES);
        }
    }

    #[test]
    fn janela_de_idempotencia_tem_pelo_menos_24h() {
        assert!(JANELA_IDEMPOTENCIA >= Duration::from_secs(24 * 3600));
    }

    #[test]
    fn prazos_curtos() {
        assert_eq!(PRAZO_PERMISSAO, Duration::from_secs(900));
        assert!(PRAZO_PARADA_APOS_CANCELAR <= Duration::from_secs(10));
        assert!(VALIDADE_CREDENCIAL_CONEXAO <= Duration::from_secs(900));
        assert!(VALIDADE_CREDENCIAL_FERRAMENTAS <= Duration::from_secs(900));
    }
}
