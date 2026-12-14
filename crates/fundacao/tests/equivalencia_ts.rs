//! Suíte de equivalência comportamental N/N contra os casos gravados dos módulos TS originais.
//! Cada arquivo `oraculos/<modulo>.cases.jsonl` foi gravado executando os módulos originais em Node 22.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use flate2::read::DeflateDecoder;
use serde::Deserialize;
use sqlx::Row;

use nucleo_fundacao::banco::{OpcoesBanco, abrir_banco, listar_migracoes, ultima_migracao};
use nucleo_fundacao::cofre::Cofre;
use nucleo_fundacao::cron::{
    FusoCron, compilar_cron, cron_casa, cron_valido, descrever_cron_pt, intervalo_estimado_min,
    limiar_de_falhas, proxima_execucao_cron,
};
use nucleo_fundacao::deps::resolver_raiz;
use nucleo_fundacao::recusa::Recusa;
use nucleo_fundacao::topicos::{
    DestinoInstrucao, TETO_NUCLEO, TOPICOS, Topico, com_topico, com_topico_com_prefixo, como_agir,
    leia_o_nucleo, linha_do_pedido, onde_ficam, sufixo_da_ferramenta, topico_da_ferramenta,
};
use nucleo_fundacao::zip::{EntradaZip, criar_zip};

type Res = Result<(), Box<dyn std::error::Error>>;

fn pasta_oraculos() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("oraculos")
}

fn ler_jsonl<T: for<'de> Deserialize<'de>>(
    nome: &str,
) -> Result<Vec<T>, Box<dyn std::error::Error>> {
    let conteudo = fs::read_to_string(pasta_oraculos().join(nome))?;
    let mut out = Vec::new();
    for linha in conteudo.lines().filter(|l| !l.trim().is_empty()) {
        out.push(serde_json::from_str::<T>(linha)?);
    }
    Ok(out)
}

fn decode_hex(s: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    if !s.len().is_multiple_of(2) {
        return Err("hex com comprimento ímpar".into());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for chunk in s.as_bytes().as_chunks::<2>().0 {
        let par = std::str::from_utf8(chunk)?;
        out.push(u8::from_str_radix(par, 16)?);
    }
    Ok(out)
}

fn parse_iso_utc_ms(s: &str) -> Result<i64, Box<dyn std::error::Error>> {
    // Formato YYYY-MM-DDTHH:MM:SSZ
    let ano: i64 = s[0..4].parse()?;
    let mes: i64 = s[5..7].parse()?;
    let dia: i64 = s[8..10].parse()?;
    let ho: i64 = s[11..13].parse()?;
    let mi: i64 = s[14..16].parse()?;
    let seg: i64 = s[17..19].parse()?;
    // Algoritmo days-from-civil de Howard Hinnant
    let y = ano - i64::from(mes <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m_adj = if mes > 2 { mes - 3 } else { mes + 9 };
    let doy = (153 * m_adj + 2) / 5 + dia - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let dias = era * 146_097 + doe - 719_468;
    Ok((dias * 86_400 + ho * 3_600 + mi * 60 + seg) * 1_000)
}

#[derive(Debug, PartialEq, Eq)]
struct EntradaZipExtraida {
    nome: String,
    metodo: u16,
    dos_tempo: u16,
    dos_data: u16,
    crc32: u32,
    dados: Vec<u8>,
}

fn ler_u16_le(b: &[u8], off: usize) -> Result<u16, Box<dyn std::error::Error>> {
    let fatia: [u8; 2] = b.get(off..off + 2).ok_or("zip truncado u16")?.try_into()?;
    Ok(u16::from_le_bytes(fatia))
}

fn ler_u32_le(b: &[u8], off: usize) -> Result<u32, Box<dyn std::error::Error>> {
    let fatia: [u8; 4] = b.get(off..off + 4).ok_or("zip truncado u32")?.try_into()?;
    Ok(u32::from_le_bytes(fatia))
}

fn extrair_zip(buf: &[u8]) -> Result<Vec<EntradaZipExtraida>, Box<dyn std::error::Error>> {
    if buf.len() < 22 {
        return Err("zip menor que EOCD".into());
    }
    let eocd = buf.len() - 22;
    assert_eq!(ler_u32_le(buf, eocd)?, 0x0605_4b50);
    let total = usize::from(ler_u16_le(buf, eocd + 8)?);
    assert_eq!(total, usize::from(ler_u16_le(buf, eocd + 10)?));
    let central_len = ler_u32_le(buf, eocd + 12)? as usize;
    let central_off = ler_u32_le(buf, eocd + 16)? as usize;
    assert_eq!(central_off + central_len, eocd);

    let mut pos = 0usize;
    let mut cpos = central_off;
    let mut saida = Vec::with_capacity(total);
    for _ in 0..total {
        assert_eq!(ler_u32_le(buf, pos)?, 0x0403_4b50);
        let metodo = ler_u16_le(buf, pos + 8)?;
        let dos_tempo = ler_u16_le(buf, pos + 10)?;
        let dos_data = ler_u16_le(buf, pos + 12)?;
        let crc = ler_u32_le(buf, pos + 14)?;
        let comp_len = ler_u32_le(buf, pos + 18)? as usize;
        let orig_len = ler_u32_le(buf, pos + 22)? as usize;
        let nome_len = usize::from(ler_u16_le(buf, pos + 26)?);
        let extra_len = usize::from(ler_u16_le(buf, pos + 28)?);
        let nome_bytes = buf
            .get(pos + 30..pos + 30 + nome_len)
            .ok_or("nome truncado")?;
        let nome = String::from_utf8(nome_bytes.to_vec())?;
        let corpo_ini = pos + 30 + nome_len + extra_len;
        let corpo = buf
            .get(corpo_ini..corpo_ini + comp_len)
            .ok_or("corpo truncado")?;

        let dados = match metodo {
            0 => corpo.to_vec(),
            8 => {
                let mut dec = DeflateDecoder::new(corpo);
                let mut out = Vec::with_capacity(orig_len);
                dec.read_to_end(&mut out)?;
                out
            }
            outro => return Err(format!("método ZIP inesperado: {outro}").into()),
        };
        assert_eq!(dados.len(), orig_len);

        // Confere diretório central correspondente
        assert_eq!(ler_u32_le(buf, cpos)?, 0x0201_4b50);
        assert_eq!(ler_u16_le(buf, cpos + 10)?, metodo);
        assert_eq!(ler_u16_le(buf, cpos + 12)?, dos_tempo);
        assert_eq!(ler_u16_le(buf, cpos + 14)?, dos_data);
        assert_eq!(ler_u32_le(buf, cpos + 16)?, crc);
        assert_eq!(ler_u32_le(buf, cpos + 20)? as usize, comp_len);
        assert_eq!(ler_u32_le(buf, cpos + 24)? as usize, orig_len);
        assert_eq!(ler_u32_le(buf, cpos + 42)? as usize, pos);
        let cnome_len = usize::from(ler_u16_le(buf, cpos + 28)?);
        assert_eq!(buf.get(cpos + 46..cpos + 46 + cnome_len), Some(nome_bytes));

        pos = corpo_ini + comp_len;
        cpos += 46 + cnome_len;
        saida.push(EntradaZipExtraida {
            nome,
            metodo,
            dos_tempo,
            dos_data,
            crc32: crc,
            dados,
        });
    }
    assert_eq!(pos, central_off);
    assert_eq!(cpos, eocd);
    Ok(saida)
}

#[derive(Deserialize)]
struct CompiladoEsperado {
    mi: Vec<u8>,
    ho: Vec<u8>,
    dm: Vec<u8>,
    me: Vec<u8>,
    ds: Vec<u8>,
    #[serde(rename = "livreDm")]
    livre_dm: bool,
    #[serde(rename = "livreDs")]
    livre_ds: bool,
}

#[derive(Deserialize)]
#[serde(tag = "fn")]
enum CasoCron {
    #[serde(rename = "compilar_e_valido")]
    Compilar {
        expr: String,
        valido: bool,
        compilado: Option<CompiladoEsperado>,
    },
    #[serde(rename = "simular")]
    Simular {
        expr: String,
        fuso: FusoCron,
        #[serde(rename = "refMs")]
        ref_ms: i64,
        proxima: Option<i64>,
        #[serde(rename = "proximaAnoNovo")]
        proxima_ano_novo: Option<i64>,
        #[serde(rename = "intervaloMin")]
        intervalo_min: i64,
        limiar: u8,
        descricao: String,
        #[serde(rename = "casaNoRef")]
        casa_no_ref: bool,
        #[serde(rename = "casaNaProxima")]
        casa_na_proxima: Option<bool>,
    },
    #[serde(rename = "descrever_invalida")]
    DescreverInvalida {
        expr: String,
        fuso: FusoCron,
        saida: String,
    },
    #[serde(rename = "limiar")]
    Limiar {
        #[serde(rename = "intervaloMin")]
        intervalo_min: i64,
        saida: u8,
    },
}

#[test]
fn equivalencia_cron_nn() -> Res {
    let casos: Vec<CasoCron> = ler_jsonl("cron.cases.jsonl")?;
    assert!(casos.len() >= 100, "esperava >= 100 casos gravados de cron");
    let fim_ano_ms = parse_iso_utc_ms("2026-12-31T23:55:00Z")?;

    for caso in casos {
        match caso {
            CasoCron::Compilar {
                expr,
                valido,
                compilado,
            } => {
                assert_eq!(cron_valido(&expr), valido, "cronValido({expr:?})");
                let c = compilar_cron(&expr);
                match (c, compilado) {
                    (None, None) => {}
                    (Some(got), Some(exp)) => {
                        assert_eq!(
                            got.mi.iter().copied().collect::<Vec<_>>(),
                            exp.mi,
                            "mi {expr:?}"
                        );
                        assert_eq!(
                            got.ho.iter().copied().collect::<Vec<_>>(),
                            exp.ho,
                            "ho {expr:?}"
                        );
                        assert_eq!(
                            got.dm.iter().copied().collect::<Vec<_>>(),
                            exp.dm,
                            "dm {expr:?}"
                        );
                        assert_eq!(
                            got.me.iter().copied().collect::<Vec<_>>(),
                            exp.me,
                            "me {expr:?}"
                        );
                        assert_eq!(
                            got.ds.iter().copied().collect::<Vec<_>>(),
                            exp.ds,
                            "ds {expr:?}"
                        );
                        assert_eq!(got.livre_dm, exp.livre_dm, "livreDm {expr:?}");
                        assert_eq!(got.livre_ds, exp.livre_ds, "livreDs {expr:?}");
                    }
                    _ => return Err(format!("divergência compilarCron({expr:?})").into()),
                }
            }
            CasoCron::Simular {
                expr,
                fuso,
                ref_ms,
                proxima,
                proxima_ano_novo,
                intervalo_min,
                limiar,
                descricao,
                casa_no_ref,
                casa_na_proxima,
            } => {
                let comp = compilar_cron(&expr).ok_or("esperava cron válido")?;
                assert_eq!(
                    proxima_execucao_cron(&expr, fuso, ref_ms),
                    proxima,
                    "prox {expr:?} {fuso:?}"
                );
                assert_eq!(
                    proxima_execucao_cron(&expr, fuso, fim_ano_ms),
                    proxima_ano_novo,
                    "proxAnoNovo {expr:?} {fuso:?}"
                );
                assert_eq!(
                    intervalo_estimado_min(&expr, fuso, ref_ms),
                    intervalo_min,
                    "intervalo {expr:?} {fuso:?}"
                );
                assert_eq!(limiar_de_falhas(intervalo_min), limiar);
                assert_eq!(
                    descrever_cron_pt(&expr, fuso),
                    descricao,
                    "desc {expr:?} {fuso:?}"
                );
                assert_eq!(
                    cron_casa(&comp, ref_ms, fuso),
                    casa_no_ref,
                    "casaRef {expr:?}"
                );
                if let Some(p) = proxima {
                    assert_eq!(
                        Some(cron_casa(&comp, p, fuso)),
                        casa_na_proxima,
                        "casaProx {expr:?}"
                    );
                }
            }
            CasoCron::DescreverInvalida { expr, fuso, saida } => {
                assert_eq!(descrever_cron_pt(&expr, fuso), saida);
            }
            CasoCron::Limiar {
                intervalo_min,
                saida,
            } => {
                assert_eq!(limiar_de_falhas(intervalo_min), saida);
            }
        }
    }
    Ok(())
}

#[derive(Deserialize)]
struct EntradaZipCaso {
    nome: String,
    #[serde(rename = "dadosHex")]
    dados_hex: String,
    #[serde(rename = "mtimeIso")]
    mtime_iso: Option<String>,
}

#[derive(Deserialize)]
struct CasoZip {
    #[serde(rename = "nomeCaso")]
    nome_caso: String,
    entradas: Vec<EntradaZipCaso>,
    #[serde(rename = "zipHex")]
    zip_hex: String,
}

#[test]
fn equivalencia_zip_nn() -> Res {
    let casos: Vec<CasoZip> = ler_jsonl("zip.cases.jsonl")?;
    assert!(casos.len() >= 5);

    for caso in casos {
        let mut buffers = Vec::with_capacity(caso.entradas.len());
        let mut mtimes = Vec::with_capacity(caso.entradas.len());
        for e in &caso.entradas {
            buffers.push(decode_hex(&e.dados_hex)?);
            mtimes.push(match &e.mtime_iso {
                Some(iso) => Some(parse_iso_utc_ms(iso)?),
                None => None,
            });
        }
        let entradas_rust: Vec<EntradaZip<'_>> = caso
            .entradas
            .iter()
            .enumerate()
            .map(|(i, e)| EntradaZip {
                nome: &e.nome,
                dados: &buffers[i],
                mtime_ms: mtimes[i],
            })
            .collect();

        let rust_zip = criar_zip(&entradas_rust)?;
        let ts_zip = decode_hex(&caso.zip_hex)?;

        let rust_itens = extrair_zip(&rust_zip)?;
        let ts_itens = extrair_zip(&ts_zip)?;
        assert_eq!(
            rust_itens, ts_itens,
            "divergência estrutural/conteúdo ZIP em {}",
            caso.nome_caso
        );

        // Para arquivos totalmente sem deflate (método 0), até o binário PKZIP é bit-a-bit idêntico
        if ts_itens.iter().all(|x| x.metodo == 0) {
            assert_eq!(
                rust_zip, ts_zip,
                "ZIP stored deve ser byte-a-byte idêntico em {}",
                caso.nome_caso
            );
        }
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(tag = "fn")]
enum CasoCofre {
    #[serde(rename = "pronto")]
    Pronto { chave: String, pronto: bool },
    #[serde(rename = "cifrar_sem_chave")]
    CifrarSemChave { status: u16 },
    #[serde(rename = "abrir_v1_real_do_node")]
    AbrirV1Real {
        chave: String,
        cifrado: String,
        esperado: Option<String>,
        #[serde(rename = "esperadoComEspacos")]
        esperado_com_espacos: Option<String>,
    },
    #[serde(rename = "abrir_invalido")]
    AbrirInvalido {
        chave: String,
        cifrado: String,
        esperado: Option<String>,
    },
}

#[test]
fn equivalencia_cofre_nn_e_interop_v1_node() -> Res {
    let casos: Vec<CasoCofre> = ler_jsonl("cofre.cases.jsonl")?;
    assert!(casos.len() >= 15);

    for caso in casos {
        match caso {
            CasoCofre::Pronto { chave, pronto } => {
                assert_eq!(Cofre::novo(&chave).pronto(), pronto, "pronto({chave:?})");
            }
            CasoCofre::CifrarSemChave { status } => {
                let c = Cofre::novo("");
                let err = c.cifrar("segredo").err().ok_or("esperava Recusa(503)")?;
                assert_eq!(err.status, status);
            }
            CasoCofre::AbrirV1Real {
                chave,
                cifrado,
                esperado,
                esperado_com_espacos,
            } => {
                let c = Cofre::novo(&chave);
                assert_eq!(c.abrir(&cifrado), esperado, "interop v1 Node -> Rust");
                assert!(
                    c.precisa_recifrar(&cifrado),
                    "v1 deve pedir recifragem para v2"
                );

                let c_esp = Cofre::novo(&format!("  {chave}  "));
                assert_eq!(c_esp.abrir(&cifrado), esperado_com_espacos);
            }
            CasoCofre::AbrirInvalido {
                chave,
                cifrado,
                esperado,
            } => {
                let c = Cofre::novo(&chave);
                assert_eq!(c.abrir(&cifrado), esperado, "invalido {cifrado:?}");
            }
        }
    }
    Ok(())
}

#[derive(Deserialize)]
struct CasoRecusa {
    status: u16,
    mensagem: String,
}

#[test]
fn equivalencia_recusa_nn() -> Res {
    let casos: Vec<CasoRecusa> = ler_jsonl("recusa.cases.jsonl")?;
    assert_eq!(casos.len(), 8);
    for c in casos {
        let r = Recusa::nova(c.status, &c.mensagem);
        assert_eq!(r.status, c.status);
        assert_eq!(r.mensagem, c.mensagem);
        assert_eq!(r.to_string(), c.mensagem);
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(tag = "fn")]
enum CasoBanco {
    #[serde(rename = "listar_e_ultima")]
    ListarEUltima {
        #[serde(rename = "arquivosNoDir")]
        arquivos_no_dir: Vec<String>,
        lista: Vec<String>,
        ultima: u32,
    },
    #[serde(rename = "abrir_novo_v0_para_v2")]
    AbrirNovo {
        #[serde(rename = "userVersion")]
        user_version: u32,
        #[serde(rename = "foreignKeys")]
        foreign_keys: i64,
        #[serde(rename = "journalMode")]
        journal_mode: String,
        #[serde(rename = "busyTimeout")]
        busy_timeout: i64,
        #[serde(rename = "qtdBackups")]
        qtd_backups: usize,
    },
    #[serde(rename = "upgrade_v2_para_v3")]
    UpgradeV2V3 {
        #[serde(rename = "userVersion")]
        user_version: u32,
        #[serde(rename = "valorMeta")]
        valor_meta: String,
        #[serde(rename = "criouSnapshot")]
        criou_snapshot: bool,
        #[serde(rename = "prefixoSnapshot")]
        prefixo_snapshot: String,
    },
    #[serde(rename = "rollback_migracao_invalida")]
    Rollback {
        #[serde(rename = "falhouMig")]
        falhou_mig: bool,
        #[serde(rename = "erroContemNome")]
        erro_contem_nome: bool,
        #[serde(rename = "userVersionAposRollback")]
        user_version_apos_rollback: u32,
        #[serde(rename = "existeTabelaParcial")]
        existe_tabela_parcial: bool,
    },
}

#[tokio::test]
async fn equivalencia_banco_nn() -> Res {
    let casos: Vec<CasoBanco> = ler_jsonl("banco.cases.jsonl")?;
    assert_eq!(casos.len(), 5);

    let tmp = tempfile::tempdir()?;
    let dir_mig = tmp.path().join("mig");
    fs::create_dir_all(&dir_mig)?;
    fs::write(
        dir_mig.join("001-base.sql"),
        "CREATE TABLE meta (chave TEXT PRIMARY KEY, valor TEXT); INSERT INTO meta VALUES ('k', 'v1');",
    )?;
    fs::write(
        dir_mig.join("002-itens.sql"),
        "CREATE TABLE itens (id INTEGER PRIMARY KEY, nome TEXT NOT NULL);",
    )?;
    let db_arq = tmp.path().join("dados").join("teste.db");
    let db_str = db_arq.to_str().ok_or("caminho inválido")?;

    for caso in casos {
        match caso {
            CasoBanco::ListarEUltima {
                arquivos_no_dir,
                lista,
                ultima,
            } => {
                let d = tempfile::tempdir()?;
                for nome in arquivos_no_dir {
                    fs::write(d.path().join(nome), "-- teste")?;
                }
                assert_eq!(listar_migracoes(d.path())?, lista);
                assert_eq!(ultima_migracao(d.path())?, ultima);
            }
            CasoBanco::AbrirNovo {
                user_version,
                foreign_keys,
                journal_mode,
                busy_timeout,
                qtd_backups,
            } => {
                let b = abrir_banco(
                    db_str,
                    OpcoesBanco {
                        migracoes_dir: Some(dir_mig.clone()),
                        ..OpcoesBanco::default()
                    },
                )
                .await?;
                let uv: i64 = sqlx::query("PRAGMA user_version")
                    .fetch_one(&b.pool)
                    .await?
                    .try_get(0)?;
                let fk: i64 = sqlx::query("PRAGMA foreign_keys")
                    .fetch_one(&b.pool)
                    .await?
                    .try_get(0)?;
                let jm: String = sqlx::query("PRAGMA journal_mode")
                    .fetch_one(&b.pool)
                    .await?
                    .try_get(0)?;
                let bt: i64 = sqlx::query("PRAGMA busy_timeout")
                    .fetch_one(&b.pool)
                    .await?
                    .try_get(0)?;
                assert_eq!(uv, i64::from(user_version));
                assert_eq!(fk, foreign_keys);
                assert_eq!(jm.to_lowercase(), journal_mode);
                assert_eq!(bt, busy_timeout);
                assert_eq!(b.snapshots.len(), qtd_backups);
                b.pool.close().await;
            }
            CasoBanco::UpgradeV2V3 {
                user_version,
                valor_meta,
                criou_snapshot,
                prefixo_snapshot,
            } => {
                fs::write(
                    dir_mig.join("003-extra.sql"),
                    "ALTER TABLE itens ADD COLUMN nota TEXT; UPDATE meta SET valor = 'v3' WHERE chave = 'k';",
                )?;
                let b = abrir_banco(
                    db_str,
                    OpcoesBanco {
                        migracoes_dir: Some(dir_mig.clone()),
                        ..OpcoesBanco::default()
                    },
                )
                .await?;
                let uv: i64 = sqlx::query("PRAGMA user_version")
                    .fetch_one(&b.pool)
                    .await?
                    .try_get(0)?;
                let val: String = sqlx::query("SELECT valor FROM meta WHERE chave = 'k'")
                    .fetch_one(&b.pool)
                    .await?
                    .try_get(0)?;
                assert_eq!(uv, i64::from(user_version));
                assert_eq!(val, valor_meta);
                assert_eq!(b.snapshots.len() == 1, criou_snapshot);
                let nome_snap = b.snapshots[0]
                    .caminho
                    .file_name()
                    .and_then(|s| s.to_str())
                    .ok_or("nome snapshot inválido")?;
                assert!(nome_snap.starts_with(&prefixo_snapshot));
                b.pool.close().await;
            }
            CasoBanco::Rollback {
                falhou_mig,
                erro_contem_nome,
                user_version_apos_rollback,
                existe_tabela_parcial,
            } => {
                fs::write(
                    dir_mig.join("004-quebrada.sql"),
                    "CREATE TABLE parcial (id INTEGER); SQL INVALIDO AQUI;",
                )?;
                let res = abrir_banco(
                    db_str,
                    OpcoesBanco {
                        migracoes_dir: Some(dir_mig.clone()),
                        ..OpcoesBanco::default()
                    },
                )
                .await;
                assert_eq!(res.is_err(), falhou_mig);
                let msg = res.err().map(|e| e.mensagem).unwrap_or_default();
                assert_eq!(msg.contains("004-quebrada.sql"), erro_contem_nome);

                fs::remove_file(dir_mig.join("004-quebrada.sql"))?;
                let b = abrir_banco(
                    db_str,
                    OpcoesBanco {
                        migracoes_dir: Some(dir_mig.clone()),
                        ..OpcoesBanco::default()
                    },
                )
                .await?;
                let uv: i64 = sqlx::query("PRAGMA user_version")
                    .fetch_one(&b.pool)
                    .await?
                    .try_get(0)?;
                let parcial = sqlx::query(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name='parcial'",
                )
                .fetch_optional(&b.pool)
                .await?;
                assert_eq!(uv, i64::from(user_version_apos_rollback));
                assert_eq!(parcial.is_some(), existe_tabela_parcial);
                b.pool.close().await;
            }
        }
    }
    Ok(())
}

#[derive(Deserialize)]
struct CasoDeps {
    ambiente: Option<String>,
    fallback: String,
    esperado: String,
}

#[test]
fn equivalencia_deps_nn() -> Res {
    let casos: Vec<CasoDeps> = ler_jsonl("deps.cases.jsonl")?;
    assert_eq!(casos.len(), 3);
    for c in casos {
        let got = resolver_raiz(c.ambiente.as_deref(), Path::new(&c.fallback));
        assert_eq!(got, PathBuf::from(&c.esperado));
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(tag = "fn")]
enum CasoTopicos {
    #[serde(rename = "constantes")]
    Constantes {
        #[serde(rename = "tetoNucleo")]
        teto_nucleo: usize,
        topicos: Vec<String>,
        #[serde(rename = "ondeFicam")]
        onde_ficam_esp: String,
        #[serde(rename = "leiaONucleo")]
        leia_o_nucleo_esp: String,
        #[serde(rename = "pastaBase")]
        pasta_base: String,
    },
    #[serde(rename = "como_agir")]
    ComoAgir {
        topico: String,
        #[serde(rename = "pastaBase")]
        pasta_base: String,
        esperado: String,
    },
    #[serde(rename = "ferramenta")]
    Ferramenta {
        #[serde(rename = "nomeCanonico")]
        nome_canonico: String,
        destino: String,
        sufixo: String,
        #[serde(rename = "descricaoBase")]
        descricao_base: String,
        #[serde(rename = "comTopicoUmaVez")]
        com_topico_uma_vez: String,
        #[serde(rename = "comTopicoDuasVezes")]
        com_topico_duas_vezes: String,
    },
    #[serde(rename = "ferramenta_desconhecida")]
    FerramentaDesconhecida {
        #[serde(rename = "nomeCanonico")]
        nome_canonico: String,
        sufixo: String,
        #[serde(rename = "descricaoBase")]
        descricao_base: String,
        #[serde(rename = "comTopicoUmaVez")]
        com_topico_uma_vez: String,
    },
    #[serde(rename = "linha_do_pedido")]
    LinhaDoPedido {
        texto: String,
        #[serde(rename = "pastaBase")]
        pasta_base: String,
        esperado: String,
    },
}

#[test]
fn equivalencia_topicos_nn() -> Res {
    let casos: Vec<CasoTopicos> = ler_jsonl("topicos.cases.jsonl")?;
    assert_eq!(casos.len(), 57);
    for c in casos {
        match c {
            CasoTopicos::Constantes {
                teto_nucleo,
                topicos,
                onde_ficam_esp,
                leia_o_nucleo_esp,
                pasta_base,
            } => {
                assert_eq!(TETO_NUCLEO, teto_nucleo);
                let lista: Vec<String> = TOPICOS.iter().map(|s| (*s).to_owned()).collect();
                assert_eq!(lista, topicos);
                assert_eq!(onde_ficam(Path::new(&pasta_base)), onde_ficam_esp);
                assert_eq!(leia_o_nucleo(Path::new(&pasta_base)), leia_o_nucleo_esp);
            }
            CasoTopicos::ComoAgir {
                topico,
                pasta_base,
                esperado,
            } => {
                let t = Topico::de_nome(&topico).ok_or("tópico inválido no oráculo")?;
                assert_eq!(como_agir(Path::new(&pasta_base), t), esperado);
            }
            CasoTopicos::Ferramenta {
                nome_canonico,
                destino,
                sufixo,
                descricao_base,
                com_topico_uma_vez,
                com_topico_duas_vezes,
            } => {
                let dest = topico_da_ferramenta(&nome_canonico).ok_or("ferramenta ausente")?;
                match dest {
                    DestinoInstrucao::Nucleo => assert_eq!(destino, "nucleo"),
                    DestinoInstrucao::Topico(t) => assert_eq!(t.as_str(), destino),
                }
                assert_eq!(sufixo_da_ferramenta(&nome_canonico), sufixo);
                let u1 = com_topico(&nome_canonico, &descricao_base);
                let u2 = com_topico(&nome_canonico, &u1);
                assert_eq!(u1, com_topico_uma_vez);
                assert_eq!(u2, com_topico_duas_vezes);
                // Com prefixo configurável
                let pref = format!("nucleo_{nome_canonico}");
                assert_eq!(
                    com_topico_com_prefixo(&pref, "nucleo_", &descricao_base),
                    com_topico_uma_vez
                );
            }
            CasoTopicos::FerramentaDesconhecida {
                nome_canonico,
                sufixo,
                descricao_base,
                com_topico_uma_vez,
            } => {
                assert_eq!(topico_da_ferramenta(&nome_canonico), None);
                assert_eq!(sufixo_da_ferramenta(&nome_canonico), sufixo);
                assert_eq!(
                    com_topico(&nome_canonico, &descricao_base),
                    com_topico_uma_vez
                );
            }
            CasoTopicos::LinhaDoPedido {
                texto,
                pasta_base,
                esperado,
            } => {
                assert_eq!(linha_do_pedido(Path::new(&pasta_base), &texto), esperado);
            }
        }
    }
    Ok(())
}
