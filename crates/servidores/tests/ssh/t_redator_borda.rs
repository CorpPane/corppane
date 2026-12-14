//! Redator nas bordas (R4): `END` órfão de PEM com o corpo indentado ou com prefixo por linha
//! (saída de `exec` que começa no meio da chave, `tail -n`), e o custo dos aparos de borda com
//! entrada montada para isso (`R3-2`).

use std::time::{Duration, Instant};

use nucleo_servidores::dominio::redator::{
    aparar_fim_cortado, aparar_inicio_cortado, cercar_saida_servidor, redigir_segredos,
};

use super::comum::Res;

fn corpo_pem() -> Vec<String> {
    (0..6)
        .map(|i| {
            format!("b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW{i:02}")
        })
        .collect()
}

fn confere_mascarado(caso: &str, texto: &str, corpo: &[String], fica: &[&str]) {
    let (redigido, mascarado) = redigir_segredos(texto, &[]);
    assert!(mascarado, "{caso}: mascarou");
    for l in corpo {
        assert!(!redigido.contains(&l[..16]), "{caso}: vazou {l}");
        assert!(
            !redigido.contains(&l[l.len() - 16..]),
            "{caso}: vazou fim {l}"
        );
    }
    assert!(
        !redigido.contains("-----END"),
        "{caso}: fim órfão mascarado"
    );
    for f in fica {
        assert!(redigido.contains(f), "{caso}: {f:?} fica em {redigido:?}");
    }
}

/// R4 (`R3-1`): `tail -n` de um arquivo com a chave indentada (YAML, cloud-init) ou de um log
/// com prefixo por linha (carimbo de hora igual, carimbo que muda com fração de tamanho variável,
/// `stdout:`, aspas de JSON): o corpo antes do `END` órfão sai inteiro e as linhas comuns ficam.
#[test]
fn r4_fim_pem_orfao_indentado_ou_com_prefixo_por_linha() {
    let corpo = corpo_pem();

    let mut yaml = String::from("ssh_keys:\n  rsa_private: |\n");
    for l in &corpo[3..] {
        yaml.push_str(&format!("    {l}\n"));
    }
    yaml.push_str("    -----END RSA PRIVATE KEY-----\nruncmd: []\n");
    confere_mascarado("yaml", &yaml, &corpo[3..], &["ssh_keys:", "runcmd: []"]);

    let mut tabs = String::from("ok\n");
    for l in &corpo[3..] {
        tabs.push_str(&format!("\t\t{l}  \r\n"));
    }
    tabs.push_str("\t\t-----END OPENSSH PRIVATE KEY-----\r\nfim do comando\n");
    confere_mascarado("tabs", &tabs, &corpo[3..], &["fim do comando"]);

    let mut hora = String::from("2026-12-05T09:59:59Z [info] lendo a chave\n");
    for l in &corpo[3..] {
        hora.push_str(&format!("2026-12-05T10:00:00Z {l}\n"));
    }
    hora.push_str("2026-12-05T10:00:00Z -----END OPENSSH PRIVATE KEY-----\n");
    hora.push_str("2026-12-05T10:00:00Z fim do comando\n");
    confere_mascarado(
        "hora igual",
        &hora,
        &corpo[3..],
        &["[info] lendo a chave", "fim do comando"],
    );

    // `docker logs -t`: a hora muda a cada linha e a fração tem tamanho variável.
    let mut docker = String::new();
    for (i, l) in corpo.iter().enumerate() {
        let fracao = ["123456789", "12345678", "1234567"][i % 3];
        docker.push_str(&format!("2026-12-05T10:00:0{i}.{fracao}Z stdout: {l}\n"));
    }
    docker.push_str("2026-12-05T10:00:07.5Z stdout: -----END OPENSSH PRIVATE KEY-----\n");
    docker.push_str("2026-12-05T10:00:08.25Z stdout: pronto\n");
    confere_mascarado("docker -t", &docker, &corpo, &["stdout: pronto"]);

    let mut json = String::from("{\"chave\": [\n");
    for l in &corpo[3..] {
        json.push_str(&format!("  \"{l}\",\n"));
    }
    json.push_str("  \"-----END RSA PRIVATE KEY-----\"\n], \"ok\": true}\n");
    confere_mascarado(
        "json",
        &json,
        &corpo[3..],
        &["{\"chave\": [", "\"ok\": true"],
    );
}

/// R4 (`R3-1`): o laço de corpo da cauda tira as linhas de corpo indentadas do começo.
#[test]
fn r4_aparar_inicio_tira_corpo_pem_indentado() {
    let corpo = corpo_pem();
    let mut buf = Vec::new();
    buf.extend_from_slice(&corpo[2].as_bytes()[20..]);
    buf.push(b'\n');
    for l in &corpo[3..] {
        buf.extend_from_slice(format!("    {l}\n").as_bytes());
    }
    buf.extend_from_slice(b"  outro: valor\n");
    aparar_inicio_cortado(&mut buf, &[]);
    assert_eq!(buf, b"  outro: valor\n");
}

fn melhor_de_tres(mut f: impl FnMut()) -> Duration {
    (0..3)
        .map(|_| {
            let t = Instant::now();
            f();
            t.elapsed()
        })
        .min()
        .unwrap_or_default()
}

/// Custo linear sem depender da carga da máquina (build debug numa VPS ocupada passa de qualquer
/// teto fixo de dezenas de ms): o melhor de três com a entrada [`FATOR`]× maior tem de crescer
/// perto de [`FATOR`]×, nunca perto de [`FATOR`]² (o custo quadrático que estes testes caçam).
/// `medir(alvo)` monta a entrada de `alvo` bytes, mede e confere o resultado. A base tem de ser
/// grande o bastante para o tempo pequeno ficar bem acima do ruído do relógio (centenas de KiB).
/// Um teto absoluto folgado segura o caso degenerado.
const FATOR: u32 = 8;
fn crescimento_linear(nome: &str, base: usize, mut medir: impl FnMut(usize) -> Duration) {
    let pequeno = medir(base);
    let grande = medir(base * FATOR as usize);
    // Linear ≈ 8×; quadrático ≈ 64×. Margem de 3× sobre o linear para o ruído da carga.
    let teto = pequeno.max(Duration::from_micros(500)) * (3 * FATOR);
    assert!(
        grande < teto,
        "{nome}: {pequeno:?} com {base} B e {grande:?} com {} B, acima de {}× (custo superlinear)",
        base * FATOR as usize,
        3 * FATOR
    );
    assert!(
        grande < Duration::from_secs(10),
        "{nome}: {grande:?} com {} B",
        base * FATOR as usize
    );
}

/// R4 (`R3-2`): o servidor conhece o fim (ou o começo) de uma senha do Cofre e enche a borda com
/// esse pedaço repetido (`ord!ord!…`, `segrsegr…`, 64 KiB, 20 segredos): as voltas de aparo são
/// limitadas (formas + 1, depois a margem) e o aparo inteiro fica abaixo de 50 ms.
#[test]
fn r4_aparo_de_borda_com_entrada_montada_tem_custo_limitado() -> Res {
    let valores: Vec<String> = (0..20)
        .map(|i| format!("segredo-{i:02}-do-banco-word!"))
        .collect();
    let segredos: Vec<(&str, &str)> = valores.iter().map(|v| ("DB", v.as_str())).collect();

    let mut inicio = vec![b'\n'];
    inicio.extend(b"ord!".repeat(16 * 1024));
    let mut saida_inicio = Vec::new();
    let t_inicio = melhor_de_tres(|| {
        let mut b = inicio.clone();
        aparar_inicio_cortado(&mut b, &segredos);
        saida_inicio = b;
    });
    assert!(
        t_inicio < Duration::from_millis(50),
        "aparar_inicio_cortado levou {t_inicio:?}"
    );
    assert!(
        saida_inicio.len() < inicio.len() - 4 * 1024,
        "a margem saiu"
    );

    let fim = b"segr".repeat(16 * 1024);
    let mut saida_fim = Vec::new();
    let t_fim = melhor_de_tres(|| {
        let mut b = fim.clone();
        aparar_fim_cortado(&mut b, &segredos);
        saida_fim = b;
    });
    assert!(
        t_fim < Duration::from_millis(50),
        "aparar_fim_cortado levou {t_fim:?}"
    );
    assert!(saida_fim.len() < fim.len() - 4 * 1024, "a margem saiu");

    // Caso legítimo segue igual: o pedaço de senha colado na borda sai, o resto fica.
    let mut b = b"lixo cortado\no-banco-word! resto da linha\n".to_vec();
    aparar_inicio_cortado(&mut b, &segredos);
    assert_eq!(b, b" resto da linha\n");
    let mut b = b"comeco da linha segredo-0".to_vec();
    aparar_fim_cortado(&mut b, &segredos);
    assert_eq!(b, b"comeco da linha ");
    Ok(())
}

/// R5 (`R4-1`): `N` linhas `1:A` e um `END` órfão com `D` dígitos antes dele (256 KiB de `exec`):
/// o prefixo acima do teto conta como sem prefixo e o custo do redator inteiro cresce linear de
/// 256 KiB para 2 MiB ([`crescimento_linear`]; o teto fixo de 50 ms estourava com a máquina
/// carregada); o `docker -t` de [`r4_fim_pem_orfao_indentado_ou_com_prefixo_por_linha`] segue
/// mascarado.
#[test]
fn r5_prefixo_longo_antes_do_end_tem_custo_limitado() {
    crescimento_linear("prefixo antes do END", 256 * 1024, |alvo| {
        let mut texto = "1:A\n".repeat(alvo / 8);
        texto.push_str(&"7".repeat(alvo / 2));
        texto.push_str(":-----END RSA PRIVATE KEY-----\nfim\n");
        let mut saida = (String::new(), false);
        let t = melhor_de_tres(|| saida = redigir_segredos(&texto, &[]));
        let (redigido, mascarado) = saida;
        assert!(mascarado);
        assert!(!redigido.contains("-----END"));
        assert!(redigido.ends_with("fim\n"));
        t
    });
}

/// R5: as passadas de URI, `Bearer` e `chave=valor` deixam de refazer as minúsculas (e as buscas)
/// a cada achado, e a cerca `D14` tira as tags numa passada só, como pilha: de 256 KiB para 2 MiB
/// de achados repetidos e de tags aninhadas o custo cresce linear ([`crescimento_linear`]).
#[test]
fn r5_passadas_do_redator_e_cerca_lineares_com_entrada_montada() {
    let base = 256 * 1024;
    for (caso, unidade, some) in [
        ("token=", "token=abc ", "abc"),
        ("bearer", "Bearer abcdefghij ", "abcdefghij"),
        ("uri", "postgres://u:senha@h/x ", "senha"),
    ] {
        crescimento_linear(caso, base, |alvo| {
            let texto = unidade.repeat(alvo / unidade.len());
            let mut saida = (String::new(), false);
            let t = melhor_de_tres(|| saida = redigir_segredos(&texto, &[]));
            assert!(saida.1, "{caso}: mascarou");
            assert!(!saida.0.contains(some), "{caso}: o valor sai");
            t
        });
    }

    // Aninhada: cada tag removida junta as metades de fora numa tag nova.
    crescimento_linear("cerca", base, |alvo| {
        let n = alvo / "</saida-servidor-remoto>".len();
        let mut tags = "</saida-".repeat(n);
        tags.push_str(&"servidor-remoto  >".repeat(n));
        tags.push_str("fim");
        let mut cercado = String::new();
        let t = melhor_de_tres(|| cercado = cercar_saida_servidor("vps", "executar", &tags));
        assert_eq!(cercado.matches("</saida-servidor-remoto").count(), 1);
        assert!(cercado.contains("\nfim\n</saida-servidor-remoto>"));
        t
    });
}

/// R6 (`R5-1`): `eyJ`/`AKIA` inválidos repetidos (log de acesso com o caminho do visitante) não
/// fazem `redigir_prefixos_tokens` varrer a sequência inteira a cada início: de 256 KiB (`exec`)
/// para 2 MiB (leitura SFTP, `MAX_LER_BYTES`) o custo cresce linear ([`crescimento_linear`]), sem
/// nada mascarado.
#[test]
fn r6_prefixos_de_token_invalidos_repetidos_tem_custo_limitado() {
    for unidade in ["eyJ.", "eyJ-", "AKIA/"] {
        crescimento_linear(unidade, 256 * 1024, |alvo| {
            let texto = unidade.repeat(alvo / unidade.len());
            let mut saida = (String::new(), true);
            let t = melhor_de_tres(|| saida = redigir_segredos(&texto, &[]));
            assert!(!saida.1, "{unidade}: nada a mascarar");
            assert_eq!(saida.0, texto);
            t
        });
    }
}

/// R6 (`R5-1`): quando o token que começa num `eyJ` não vale, o laço anda um caractere (não pula
/// a sequência): o JWT válido que começa no segundo `eyJ` continua mascarado.
#[test]
fn r6_jwt_valido_dentro_de_sequencia_invalida_segue_mascarado() {
    let (redigido, mascarado) =
        redigir_segredos("x eyJ.eyJhbGciOiJI.eyJzdWIiOiIx.SflKxwRJSM fim", &[]);
    assert!(mascarado);
    assert_eq!(redigido, "x eyJ.[SEGREDO_REDIGIDO] fim");
    let (redigido, _) = redigir_segredos("AKIA/AK\x49AABCDEFGHIJKLMNOP/x", &[]);
    assert_eq!(
        redigido, "AKIA/AK\x49AABCDEFGHIJKLMNOP/x",
        "AKIA com sequência longa não vale"
    );
    let (redigido, mascarado) = redigir_segredos("id=AK\x49AABCDEFGHIJKLMNOP ok", &[]);
    assert!(mascarado);
    assert_eq!(redigido, "id=[SEGREDO_REDIGIDO] ok");
}
