//! O agente falso responde ao `initialize` e anuncia os três modos. Este
//! teste também faz o `cargo test` do workspace compilar o executável
//! `motor-agente-falso`, que os testes de aceite usam.

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

#[test]
fn responde_initialize_e_session_new() {
    let mut f = Command::new(env!("CARGO_BIN_EXE_motor-agente-falso"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut entrada = f.stdin.take().unwrap();
    let mut saida = BufReader::new(f.stdout.take().unwrap());
    let mut linha = String::new();
    writeln!(
        entrada,
        r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":1}}}}"#
    )
    .unwrap();
    saida.read_line(&mut linha).unwrap();
    let v: serde_json::Value = serde_json::from_str(&linha).unwrap();
    assert_eq!(v["result"]["protocolVersion"], 1);
    linha.clear();
    writeln!(entrada, r#"{{"jsonrpc":"2.0","id":2,"method":"session/new","params":{{"cwd":"/","mcpServers":[]}}}}"#).unwrap();
    saida.read_line(&mut linha).unwrap();
    let v: serde_json::Value = serde_json::from_str(&linha).unwrap();
    assert_eq!(v["result"]["modes"]["currentModeId"], "yolo");
    assert_eq!(
        v["result"]["modes"]["availableModes"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    drop(entrada);
    let _ = f.wait();
}
