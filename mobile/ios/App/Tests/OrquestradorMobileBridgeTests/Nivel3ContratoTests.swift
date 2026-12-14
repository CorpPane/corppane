import CryptoKit
import Foundation
import XCTest
@testable import OrquestradorMobileBridge

/// R5-1: vetor comum com `crates/clientes-nativos/tests/verificadores.rs`
/// (`r5_1_vetor_comum_mensagem_nivel3_aparelho`) e `Nivel3ContratoTest.kt`.
/// O `portal-testes/nivel3-contrato.test.mjs` confere que os três trazem os mesmos valores.
final class Nivel3ContratoTests: XCTestCase {
    private let desafio = "0f1e2d3c4b5a69788796a5b4c3d2e1f0"
    private let hash = "635dacb2c06975d048f75251a5f7b035b1a70cd6bfbb1c9b788095d55a68a61f"
    private let sha256Esperado = "216bff42560251a6bc4e3ba3536c997428cea54f36dfab798f6c3527ccc7cbbd"

    private func hex<D: Sequence>(_ d: D) -> String where D.Element == UInt8 {
        d.map { String(format: "%02x", $0) }.joined()
    }

    func testMensagemIgualAoServidor() {
        let m = Nivel3Contrato.montarMensagem(desafioId: desafio, acaoHashSha256: hash)
        XCTAssertEqual(m.count, 133)
        XCTAssertEqual(hex(SHA256.hash(data: m)), sha256Esperado)
    }

    func testComprimentoNaFrenteSeparaOsCampos() {
        XCTAssertNotEqual(
            Nivel3Contrato.montarMensagem(desafioId: "ab", acaoHashSha256: "c"),
            Nivel3Contrato.montarMensagem(desafioId: "a", acaoHashSha256: "bc")
        )
    }

    func testCorpoSoComOsCamposDoServidor() {
        let c = Nivel3Contrato.corpoConfirmar(assinaturaB64Url: "AAA")
        XCTAssertEqual(Set(c.keys), ["metodo", "assinatura_aparelho"])
        XCTAssertEqual(c["metodo"] as? String, "aparelho")
    }

    /// : o iPhone confirma o Nível 3 só pela Passkey; a resposta da casca leva a tela para ela.
    func testIphoneSoPasskey() {
        let r = Nivel3Contrato.respostaSoPasskey()
        XCTAssertEqual(r["ok"] as? Bool, false)
        XCTAssertEqual(r["cancelado"] as? Bool, false)
        XCTAssertEqual(r["motivo"] as? String, "metodo_aparelho_desligado")
    }

    func testMotivoServidor() {
        let d = Data(#"{"ok":false,"erro":{"codigo":"auth.atestacao_ausente"}}"#.utf8)
        XCTAssertEqual(Nivel3Contrato.motivoServidor(d, padrao: "x"), "atestacao_ausente")
        XCTAssertEqual(Nivel3Contrato.motivoServidor(Data("{}".utf8), padrao: "x"), "x")
        XCTAssertEqual(Nivel3Contrato.motivoServidor(Data(#"{"erro":{"codigo":"<b>"}}"#.utf8), padrao: "x"), "x")
    }

    // R1-2: vetor de `s` alto comum com `AssinaturaP256Test.kt` e `tests/verificadores.rs`.
    private let pubSec1 = "BGD-1LolWp0xyWHrdMY1bWjASbiSO2H6bOZpYi5g8p-2eQP-EAi4vJmkGunpVii8ZPLxsgwtfp9Rd6PClNRGIpk"
    private let alto = "453f57337cdca35c3b2ff46c714a8461be254479337625de92750c319a5a58acba07e916ec03eadba29e7c70adb2bef57d95448ecb1c0ce23c726397ba36dd57"
    private let baixo = "453f57337cdca35c3b2ff46c714a8461be254479337625de92750c319a5a58ac45f816e813fc15255d61838f524d410a3f51b61edbfb91a2b747672b422c47fa"

    private func bytes(_ h: String) -> Data {
        var d = Data()
        var i = h.startIndex
        while i < h.endIndex {
            let j = h.index(i, offsetBy: 2)
            d.append(UInt8(h[i..<j], radix: 16)!)
            i = j
        }
        return d
    }

    func testSAltoViraBaixoEValeParaAMesmaChave() throws {
        XCTAssertEqual(AssinaturaP256.sBaixo(bytes(alto)), bytes(baixo))
        XCTAssertEqual(AssinaturaP256.sBaixo(bytes(baixo)), bytes(baixo))
        var b64 = pubSec1.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while b64.count % 4 != 0 { b64 += "=" }
        let chave = try P256.Signing.PublicKey(x963Representation: Data(base64Encoded: b64)!)
        let msg = Nivel3Contrato.montarMensagem(desafioId: desafio, acaoHashSha256: hash)
        for rs in [alto, baixo] {
            let sig = try P256.Signing.ECDSASignature(rawRepresentation: bytes(rs))
            XCTAssertTrue(chave.isValidSignature(sig, for: msg))
        }
    }

    func testSoAbreOPromptComOMetodoAparelho() {
        XCTAssertTrue(Nivel3Contrato.aceitaAparelho(["passkey", "aparelho"]))
        XCTAssertFalse(Nivel3Contrato.aceitaAparelho(["passkey"]))
        XCTAssertFalse(Nivel3Contrato.aceitaAparelho(nil))
        XCTAssertFalse(Nivel3Contrato.hashValido(hash + "\n"), "R1-7: \\n no fim não passa")
    }

    func testValidacoes() {
        XCTAssertTrue(Nivel3Contrato.hashValido(hash))
        XCTAssertFalse(Nivel3Contrato.hashValido(hash.uppercased()))
        XCTAssertTrue(Nivel3Contrato.tentativaValida(""))
        XCTAssertFalse(Nivel3Contrato.tentativaValida("a|b"))
        XCTAssertNotEqual(Nivel3Contrato.chaveTentativa(desafio, "t1"), Nivel3Contrato.chaveTentativa(desafio, "t2"))
    }
}
