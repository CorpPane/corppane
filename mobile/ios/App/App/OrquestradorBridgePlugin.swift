@preconcurrency import Capacitor
import CryptoKit
import Foundation
import SafariServices
import Security
import UIKit
import UserNotifications
@preconcurrency import WebKit

/// R5-1: contrato do Nível 3 nativo com o servidor (o mesmo de `Nivel3Contrato.kt` no Android).
/// - GET `/api/v1/auth/nivel3/desafios/{id}` devolve `resumo_canonico` e `acao_hash_sha256` (`c3_pessoas.rs`).
/// - A casca assina `montarMensagem`: os bytes de `montar_mensagem_nivel3_aparelho` (`clientes-nativos/src/verificadores.rs`),
///   `"nivel3/biometria-aparelho/v1\0"` + `desafio_id` + `acao_hash_sha256`, cada campo com u32 big-endian na frente.
/// - POST `.../confirmar` leva só `{"metodo":"aparelho","assinatura_aparelho":"<Base64URL r||s>"}` (`deny_unknown_fields`).
/// - R5-3: cancelamento registrado por tentativa (`desafio_id` + `tentativa`), não por desafio.
/// - (decisão do Leo): no iPhone o Nível 3 é só pela Passkey. A casca responde [respostaSoPasskey] e não assina;
///   a mensagem e o corpo ficam aqui pelo vetor comum com o servidor e o Android.
public enum Nivel3Contrato {
    public static let dominioMensagem = "nivel3/biometria-aparelho/v1\u{0}"
    private static let reTentativa = try! NSRegularExpression(pattern: "^[A-Za-z0-9_-]{0,64}\\z")
    private static let reHash = try! NSRegularExpression(pattern: "^[0-9a-f]{64}\\z")

    private static func casa(_ re: NSRegularExpression, _ texto: String) -> Bool {
        let range = NSRange(texto.startIndex..<texto.endIndex, in: texto)
        return re.firstMatch(in: texto, options: [], range: range) != nil
    }

    public static func tentativaValida(_ t: String) -> Bool { casa(reTentativa, t) }

    /// `acao_hash_sha256` do servidor: 64 hex minúsculos (R1-7: `\z` e contagem, sem `\n` no fim).
    public static func hashValido(_ h: String) -> Bool { h.utf8.count == 64 && casa(reHash, h) }

    /// R1-1: o GET anuncia `metodos_aceitos`; sem `aparelho` (flag do servidor desligada) a casca não abre o prompt.
    public static func aceitaAparelho(_ metodosAceitos: [String]?) -> Bool { metodosAceitos?.contains("aparelho") == true }

    /// Chave do registro de cancelamento; JS antigo (sem `tentativa`) cai em "".
    public static func chaveTentativa(_ desafioId: String, _ tentativa: String) -> String { "\(desafioId)|\(tentativa)" }

    private static func anexarCampo(_ buf: inout Data, _ dados: Data) {
        var tam = UInt32(dados.count).bigEndian
        withUnsafeBytes(of: &tam) { buf.append(contentsOf: $0) }
        buf.append(dados)
    }

    /// `montar_mensagem_nivel3_aparelho(desafio_id, acao_hash_sha256)` do servidor.
    public static func montarMensagem(desafioId: String, acaoHashSha256: String) -> Data {
        var buf = Data(dominioMensagem.utf8)
        anexarCampo(&buf, Data(desafioId.utf8))
        anexarCampo(&buf, Data(acaoHashSha256.utf8))
        return buf
    }

    /// Corpo do POST `.../confirmar` pelo método `aparelho`.
    public static func corpoConfirmar(assinaturaB64Url: String) -> [String: Any] {
        ["metodo": "aparelho", "assinatura_aparelho": assinaturaB64Url]
    }

    ///  (decisão do Leo): o iPhone confirma o Nível 3 só pela Passkey. A resposta da casca a
    /// `auth.confirmarNivel3`, que a tela (`servidores-api.js`) leva para a Passkey, como `atestacao_ausente`.
    public static func respostaSoPasskey() -> [String: Any] {
        ["ok": false, "cancelado": false, "motivo": "metodo_aparelho_desligado"]
    }

    /// Código de erro do servidor (`{"erro":{"codigo":"auth.x"}}`) sem o prefixo `auth.`, só [a-z0-9_].
    public static func motivoServidor(_ dados: Data?, padrao: String) -> String {
        guard let dados,
              let json = try? JSONSerialization.jsonObject(with: dados) as? [String: Any],
              let erro = json["erro"] as? [String: Any],
              var codigo = erro["codigo"] as? String else { return padrao }
        if codigo.prefix(5) == "auth." { codigo.removeFirst(5) }
        let ok = !codigo.isEmpty && codigo.count <= 64 && codigo.unicodeScalars.allSatisfy {
            ("a"..."z").contains($0) || ("0"..."9").contains($0) || $0 == "_"
        }
        return ok ? codigo : padrao
    }
}

/// R1-2: assinatura ECDSA P-256 em `r||s` (64 bytes) com `s` baixo. O verificador do servidor
/// (`verificar_com_chave`, `clientes-nativos/src/verificadores.rs`) recusa `s > n/2` (maleabilidade): vale para o
/// Nível 3 e para o DPoP. Nem o Secure Enclave nem a CryptoKit garantem `s` baixo.
public enum AssinaturaP256 {
    /// Ordem `n` da curva P-256, big-endian.
    static let ordem: [UInt8] = [
        0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84,
        0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51
    ]
    /// `n / 2` (arredondado para baixo), big-endian.
    static let metade: [UInt8] = [
        0x7F, 0xFF, 0xFF, 0xFF, 0x80, 0x00, 0x00, 0x00,
        0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xDE, 0x73, 0x7D, 0x56, 0xD3, 0x8B, 0xCF, 0x42,
        0x79, 0xDC, 0xE5, 0x61, 0x7E, 0x31, 0x92, 0xA8
    ]

    /// Se `s > n/2`, troca por `n − s` (a assinatura continua válida para a mesma chave e mensagem).
    public static func sBaixo(_ rs: Data) -> Data {
        guard rs.count == 64 else { return rs }
        let b = [UInt8](rs)
        let s = Array(b[32..<64])
        // Mesmo tamanho e big-endian: a ordem lexicográfica é a numérica.
        if s == metade || s.lexicographicallyPrecedes(metade) { return rs }
        var novo = [UInt8](repeating: 0, count: 32)
        var emprestimo = 0
        for i in stride(from: 31, through: 0, by: -1) {
            var d = Int(ordem[i]) - Int(s[i]) - emprestimo
            if d < 0 {
                d += 256
                emprestimo = 1
            } else {
                emprestimo = 0
            }
            novo[i] = UInt8(d)
        }
        return Data(b[0..<32]) + Data(novo)
    }
}

/// Validador estrutural de URL e rotas para iOS (Sec-W2 / CM-41.2 / CM-18).
/// Analisa URLs via URLComponents + validação lexical estrita de autoridade/ASCII/Punycode,
/// sem nenhuma checagem de prefixo sobre strings cruas.
public enum UrlGuardaIOS {
    public struct ResultadoUrl: Sendable {
        public let permitida: Bool
        public let urlNormalizada: URL?
        public let host: String?
        public let motivo: String?
    }

    private static let esquemasPerigosos: Set<String> = [
        "javascript", "data", "blob", "file", "intent", "vbscript", "about"
    ]

    private static let parametrosProibidos: Set<String> = [
        "token", "access_token", "bearer", "auth", "authorization", "key", "secret",
        "senha", "password", "ticket", "bilhete", "refresh_token", "id_token", "jwt",
        "api_key", "apikey", "codigo_pareamento", "device_token", "orq_at", "orq_rt",
        "session", "motor_sessao", "motor_web", "__host-motor_web"
    ]

    private static let reEsquemaAutoridade = try! NSRegularExpression(pattern: "^([A-Za-z][A-Za-z0-9+.-]*):\\/\\/([^\\/?#]*)")
    private static let reHostAscii = try! NSRegularExpression(pattern: "^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$")
    private static let reHostNumerico = try! NSRegularExpression(pattern: "\\.\\d+$")
    private static let reRotaPermitida = try! NSRegularExpression(pattern: "^\\/api\\/(?:v1|orq)\\/[\\x21-\\x7e]{1,2000}$")
    private static let reRotaMidia = try! NSRegularExpression(pattern: "^\\/api\\/v1\\/(?:areas\\/[A-Za-z0-9._-]{1,64}\\/arquivos\\/(?:conteudo|previa|miniatura|pdf\\/pagina\\/[1-9][0-9]{0,4})|midias\\/[A-Za-z0-9_-]{22,128}(?:\\/miniatura)?)$")
    private static let reDeepLink = try! NSRegularExpression(pattern: "^\\/(?:conversas\\/nova|orq\\/(?:caixa|por-ti|conversas|equipe|agenda|subir)|mesa|caixa|por-ti|conversas)(?:\\/[A-Za-z0-9._-]{1,128})?$")
    private static let reDotSegment = try! NSRegularExpression(pattern: "(^|\\/)(?:\\.{1,2}|%2e(?:\\.|%2e)?|\\.%2e)(\\/|$)", options: [.caseInsensitive])
    private static let reCursor = try! NSRegularExpression(pattern: "^g1:[0-9]+$")
    private static let reDesafioId = try! NSRegularExpression(pattern: "^[A-Za-z0-9_-]{8,128}$")
    private static let reSlugApp = try! NSRegularExpression(pattern: "^[a-z0-9][a-z0-9-]{0,63}$")
    private static let rePushInscricaoId = try! NSRegularExpression(pattern: "^[A-Za-z0-9_-]{8,128}$")

    private static func casa(_ re: NSRegularExpression, em texto: String) -> Bool {
        let range = NSRange(texto.startIndex..<texto.endIndex, in: texto)
        return re.firstMatch(in: texto, options: [], range: range) != nil
    }

    public static func validarCursorVersionado(_ valor: String?) -> Bool {
        guard let v = valor else { return false }
        return casa(reCursor, em: v)
    }

    public static func validarDesafioId(_ valor: String) -> Bool {
        return casa(reDesafioId, em: valor)
    }

    public static func validarSlugApp(_ valor: String) -> Bool {
        return casa(reSlugApp, em: valor)
    }

    public static func validarPushInscricaoId(_ valor: String) -> Bool {
        return casa(rePushInscricaoId, em: valor)
    }

    private static func temControleOuBarraInvertida(_ s: String) -> Bool {
        for scalar in s.unicodeScalars {
            if scalar.value <= 0x20 || scalar.value == 0x7F || scalar == "\\" {
                return true
            }
        }
        return false
    }

    private static func ehAsciiImprimivel(_ s: String) -> Bool {
        for scalar in s.unicodeScalars {
            if scalar.value < 0x21 || scalar.value > 0x7E {
                return false
            }
        }
        return true
    }

    private static func contemRotuloPunycode(_ host: String) -> Bool {
        for rotulo in host.split(separator: ".") {
            let low = rotulo.lowercased()
            if low.count >= 4 {
                let idx = low.index(low.startIndex, offsetBy: 4)
                if low[..<idx] == "xn--" { return true }
            }
        }
        return false
    }

    public static func validarUrlPermitida(
        _ cru: String,
        hostsPermitidos: Set<String>,
        portaEsperada: Int? = nil
    ) -> ResultadoUrl {
        if cru.isEmpty || cru.count > 2048 || temControleOuBarraInvertida(cru) {
            return ResultadoUrl(permitida: false, urlNormalizada: nil, host: nil, motivo: "url_invalida")
        }
        guard let comps = URLComponents(string: cru), let url = comps.url else {
            return ResultadoUrl(permitida: false, urlNormalizada: nil, host: nil, motivo: "url_malformada")
        }
        let esquema = (comps.scheme ?? "").lowercased()
        if esquema == "http" {
            return ResultadoUrl(permitida: false, urlNormalizada: nil, host: nil, motivo: "esquema_http_proibido")
        }
        if esquemasPerigosos.contains(esquema) {
            return ResultadoUrl(permitida: false, urlNormalizada: nil, host: nil, motivo: "esquema_perigoso")
        }
        if esquema != "https" {
            return ResultadoUrl(permitida: false, urlNormalizada: nil, host: nil, motivo: "esquema_proprio_proibido")
        }

        let range = NSRange(cru.startIndex..<cru.endIndex, in: cru)
        guard let match = reEsquemaAutoridade.firstMatch(in: cru, options: [], range: range),
              let rEsq = Range(match.range(at: 1), in: cru),
              let rAut = Range(match.range(at: 2), in: cru) else {
            return ResultadoUrl(permitida: false, urlNormalizada: nil, host: nil, motivo: "autoridade_ausente")
        }
        let esquemaBruto = String(cru[rEsq])
        let autoridadeBruta = String(cru[rAut])

        if esquemaBruto != "https" || autoridadeBruta.contains(where: { $0 >= "A" && $0 <= "Z" }) {
            return ResultadoUrl(permitida: false, urlNormalizada: nil, host: nil, motivo: "maiusculas_fora_normalizacao")
        }
        if autoridadeBruta.contains("%") {
            return ResultadoUrl(permitida: false, urlNormalizada: nil, host: nil, motivo: "percent_encoding_autoridade")
        }
        if autoridadeBruta.contains("@") || comps.user != nil || comps.password != nil {
            return ResultadoUrl(permitida: false, urlNormalizada: nil, host: nil, motivo: "userinfo_proibido")
        }
        if !ehAsciiImprimivel(autoridadeBruta) {
            return ResultadoUrl(permitida: false, urlNormalizada: nil, host: nil, motivo: "homografo_idn")
        }
        // Sec-W2: rejeita porta ausente ou dois-pontos sem porta (ex.: https://nucleo.exemplo:/)
        if autoridadeBruta.contains(":") {
            guard let porta = portaEsperada,
                  comps.port == porta,
                  !autoridadeBruta.hasSuffix(":") else {
                return ResultadoUrl(permitida: false, urlNormalizada: nil, host: nil, motivo: "porta_nao_permitida")
            }
        } else if portaEsperada != nil {
            return ResultadoUrl(permitida: false, urlNormalizada: nil, host: nil, motivo: "porta_nao_permitida")
        }

        let hostBruto = String(autoridadeBruta.split(separator: ":", maxSplits: 1).first ?? "")
        guard let hostParsed = comps.host,
              hostParsed == hostBruto,
              casa(reHostAscii, em: hostParsed) else {
            return ResultadoUrl(permitida: false, urlNormalizada: nil, host: nil, motivo: "host_invalido")
        }
        if !hostsPermitidos.contains(hostParsed) {
            let motivo = contemRotuloPunycode(hostParsed) ? "homografo_idn" : "host_nao_permitido"
            return ResultadoUrl(permitida: false, urlNormalizada: nil, host: nil, motivo: motivo)
        }
        return ResultadoUrl(permitida: true, urlNormalizada: url, host: hostParsed, motivo: nil)
    }

    public static func validarUrlExterna(_ cru: String) -> ResultadoUrl {
        let range = NSRange(cru.startIndex..<cru.endIndex, in: cru)
        var hostsTemp: Set<String> = []
        if let match = reEsquemaAutoridade.firstMatch(in: cru, options: [], range: range),
           let rAut = Range(match.range(at: 2), in: cru) {
            let host = String(cru[rAut].split(separator: ":", maxSplits: 1).first ?? "")
            if casa(reHostAscii, em: host) {
                hostsTemp.insert(host)
            }
        }
        let base = validarUrlPermitida(cru, hostsPermitidos: hostsTemp, portaEsperada: nil)
        guard base.permitida, let host = base.host else { return base }
        if contemRotuloPunycode(host) {
            return ResultadoUrl(permitida: false, urlNormalizada: nil, host: nil, motivo: "homografo_idn")
        }
        if !host.contains(".")
            || host == "localhost"
            || host.hasSuffix(".localhost")
            || casa(reHostNumerico, em: host) {
            return ResultadoUrl(permitida: false, urlNormalizada: nil, host: nil, motivo: "host_local_proibido")
        }
        return base
    }

    public static func contemParametroProibido(_ queryBruta: String?) -> Bool {
        guard let q = queryBruta, !q.isEmpty else { return false }
        for par in q.split(separator: "&") {
            let chaveBruta = String(par.split(separator: "=", maxSplits: 1).first ?? "")
            let semMais = chaveBruta.replacingOccurrences(of: "+", with: " ")
            let decodificada = (semMais.removingPercentEncoding ?? semMais)
                .trimmingCharacters(in: .whitespacesAndNewlines)
                .lowercased()
            if parametrosProibidos.contains(decodificada) {
                return true
            }
        }
        return false
    }

    public static func validarRotaNativa(_ rota: String) -> Bool {
        if !casa(reRotaPermitida, em: rota) { return false }
        if rota.contains("#") || rota.contains("@") || rota.contains("://") || rota.contains("\\") { return false }
        let low = rota.lowercased()
        if low.contains("%5c") || low.contains("%2f") { return false }
        let partes = rota.split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false)
        let caminho = String(partes[0])
        let query = partes.count > 1 ? String(partes[1]) : ""
        if caminho.contains("//") || casa(reDotSegment, em: caminho) { return false }
        return !contemParametroProibido(query)
    }

    public static func validarRotaMidiaLocal(_ rota: String) -> Bool {
        guard validarRotaNativa(rota) else { return false }
        let caminho = String(rota.split(separator: "?", maxSplits: 1).first ?? "")
        return casa(reRotaMidia, em: caminho)
    }

    /// Sec-W6 / CM-18 / W-129: valida caminho de deep link preservando query e fragmento legítimos
    /// (ex.: /conversas/nova#rascunho=<id>, /orq/por-ti?tipo=duvida&id=42) e recusando parâmetros proibidos.
    public static func validarCaminhoDeepLink(_ caminhoCompleto: String) -> String? {
        if caminhoCompleto.isEmpty || caminhoCompleto.count > 1024 || temControleOuBarraInvertida(caminhoCompleto) {
            return nil
        }
        if caminhoCompleto.contains("@") || caminhoCompleto.contains("://") {
            return nil
        }
        let low = caminhoCompleto.lowercased()
        if low.contains("%5c") { return nil }

        let partesHash = caminhoCompleto.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false)
        let antesHash = String(partesHash[0])
        let fragmento = partesHash.count > 1 ? String(partesHash[1]) : ""

        let partesQuery = antesHash.split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false)
        let path = String(partesQuery[0])
        let query = partesQuery.count > 1 ? String(partesQuery[1]) : ""

        if path.contains("//") || !casa(reDeepLink, em: path) || casa(reDotSegment, em: path) {
            return nil
        }
        if contemParametroProibido(query) || contemParametroProibido(fragmento) {
            return nil
        }

        var resultado = path
        if !query.isEmpty {
            resultado += "?\(query)"
        }
        if !fragmento.isEmpty {
            resultado += "#\(fragmento)"
        }
        return resultado
    }
}

/// Delegate de URLSession que bloqueia redirecionamento automático (Sec-W1 / CM-36.2).
/// Impede vazamento de cabeçalhos Bearer/DPoP para destinos redirecionados.
public final class RedirecionamentoBloqueadoDelegate: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    public func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }
}

/// Caixa `@unchecked Sendable` para transportar `WKURLSchemeTask` sob Swift 6 estrito,
/// garantindo que todos os callbacks `didReceive`/`didFinish` sejam serializados na `@MainActor` (R2-9).
private final class CaixaSchemeTask: @unchecked Sendable {
    let id: ObjectIdentifier
    let task: any WKURLSchemeTask

    init(_ task: any WKURLSchemeTask) {
        self.id = ObjectIdentifier(task as AnyObject)
        self.task = task
    }
}

/// Caixa `@unchecked Sendable` para transportar `CAPPluginCall` sob Swift 6 estrito (R2-9).
private final class CaixaPluginCall: @unchecked Sendable {
    let call: CAPPluginCall
    init(_ call: CAPPluginCall) { self.call = call }
}

/// Manipulador WKURLSchemeHandler local na MESMA ORIGEM `capacitor://localhost` (W-130.1 / CM-36.2 / R2-2 / R2-9).
///
/// - Envolve o `WebViewAssetHandler` do Capacitor no esquema `"capacitor"`: qualquer requisição fora de
///   `/_nucleo_midia/*` é delegada intacta ao `fallbackAssetHandler` (mantendo `www/` funcionando em 100%).
/// - Intercepta `capacitor://localhost/_nucleo_midia/*` na mesma origem do pacote (compatível com `urlMidiaLocal`,
///   `CSP_WEB` `'self'`, `CORP: same-origin` e `CSP_PREVIA` `frame-ancestors 'self'`).
/// - Serializa estado e entrega (`didReceive`/`didFinish`) exclusivamente na `@MainActor` (mesma thread de `stop()`),
///   eliminando corrida `NSInternalInconsistencyException` e erros de `Sendable` sob Swift 6.
@MainActor
public final class OrquestradorMidiaSchemeHandler: NSObject, WKURLSchemeHandler {
    public struct CredenciaisMidia: Sendable {
        public let host: String
        public let bearer: String
        public let assinarDpop: @Sendable (String, String, String) -> String
    }

    public enum ResultadoRenovacao: Sendable {
        case renovado
        case revogado
        case indisponivel
    }

    public static let esquemaLocal = "capacitor"
    public static let prefixoMidia = "/_nucleo_midia"

    // CM-21 / crates/servico/src/seguranca.rs:89-90 (espelho exato)
    public static let cspConteudo = "sandbox; default-src 'none'; frame-ancestors 'none'"
    public static let cspPrevia = "sandbox; default-src 'none'; img-src data:; style-src 'unsafe-inline'; font-src data:; form-action 'none'; base-uri 'none'; frame-ancestors 'self'"

    private let fallbackAssetHandler: (any WKURLSchemeHandler)?
    private let provedorAuth: @Sendable () -> CredenciaisMidia?
    private let tentarRenovar: @Sendable () async -> ResultadoRenovacao
    private let onRevogado: @Sendable (String) -> Void
    private let sessao: URLSession

    // R2-9 / R3-1: apenas tarefas de mídia ativas são rastreadas na @MainActor (IDs são removidos atomicamente
    // em stop() ou antes de didReceive/didFinish, evitando vazamento e reuso quebrado de ObjectIdentifier).
    private var tarefasMidiaPendentes: Set<ObjectIdentifier> = []
    private var tarefasAtivas: [ObjectIdentifier: URLSessionDataTask] = [:]

    public init(
        fallbackAssetHandler: (any WKURLSchemeHandler)?,
        provedorAuth: @escaping @Sendable () -> CredenciaisMidia?,
        tentarRenovar: @escaping @Sendable () async -> ResultadoRenovacao,
        onRevogado: @escaping @Sendable (String) -> Void
    ) {
        self.fallbackAssetHandler = fallbackAssetHandler
        self.provedorAuth = provedorAuth
        self.tentarRenovar = tentarRenovar
        self.onRevogado = onRevogado
        let config = URLSessionConfiguration.ephemeral
        config.httpShouldSetCookies = false
        config.httpCookieAcceptPolicy = .never
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        self.sessao = URLSession(configuration: config, delegate: RedirecionamentoBloqueadoDelegate(), delegateQueue: nil)
    }

    /// Identifica se uma URL pertence ao prefixo `/_nucleo_midia` na origem local exata `capacitor://localhost` (porta ausente).
    public static func ehRequisicaoMidiaLocal(_ url: URL) -> Bool {
        guard url.scheme?.lowercased() == esquemaLocal,
              url.host?.lowercased() == "localhost",
              url.port == nil else {
            return false
        }
        let caminho = url.path
        if caminho == prefixoMidia { return true }
        let alvo = prefixoMidia + "/"
        if caminho.count >= alvo.count {
            let idx = caminho.index(caminho.startIndex, offsetBy: alvo.count)
            return String(caminho[..<idx]) == alvo
        }
        return false
    }

    /// Extrai a rota interna `/api/v1/...` a partir de `capacitor://localhost/_nucleo_midia/api/v1/...`.
    internal static func extrairRotaMidia(_ reqUrl: URL) -> String? {
        guard ehRequisicaoMidiaLocal(reqUrl) else { return nil }
        let caminhoBruto = reqUrl.path
        let query = reqUrl.query.map { "?\($0)" } ?? ""
        guard caminhoBruto.count > prefixoMidia.count else { return nil }
        let idx = caminhoBruto.index(caminhoBruto.startIndex, offsetBy: prefixoMidia.count)
        return String(caminhoBruto[idx...]) + query
    }

    public func webView(_ webView: WKWebView, start urlSchemeTask: any WKURLSchemeTask) {
        let req = urlSchemeTask.request
        guard let reqUrl = req.url else {
            responderErroImediato(task: urlSchemeTask, status: 400)
            return
        }

        // R2-2 / R3-1: tudo fora de capacitor://localhost/_nucleo_midia/* vai direto ao WebViewAssetHandler (sem reter ID)
        if !Self.ehRequisicaoMidiaLocal(reqUrl) {
            fallbackAssetHandler?.webView(webView, start: urlSchemeTask)
            return
        }

        let metodo = (req.httpMethod ?? "GET").uppercased()
        // W-130.1: aceita exclusivamente GET e HEAD
        guard metodo == "GET" || metodo == "HEAD" else {
            responderErroImediato(task: urlSchemeTask, status: 405)
            return
        }

        guard let rotaInterna = Self.extrairRotaMidia(reqUrl),
              UrlGuardaIOS.validarRotaMidiaLocal(rotaInterna) else {
            responderErroImediato(task: urlSchemeTask, status: 403)
            return
        }

        let caixa = CaixaSchemeTask(urlSchemeTask)
        tarefasMidiaPendentes.insert(caixa.id)

        let rangeHeader = req.value(forHTTPHeaderField: "Range")
        let ifRangeHeader = req.value(forHTTPHeaderField: "If-Range")
        executarBuscaUpstream(
            caixa: caixa,
            reqUrl: reqUrl,
            metodo: metodo,
            rotaInterna: rotaInterna,
            rangeHeader: rangeHeader,
            ifRangeHeader: ifRangeHeader,
            jaTentouRenovar: false
        )
    }

    public func webView(_ webView: WKWebView, stop urlSchemeTask: any WKURLSchemeTask) {
        let taskId = ObjectIdentifier(urlSchemeTask as AnyObject)
        // R3-1: remove atomicamente de tarefasMidiaPendentes se for tarefa de mídia; caso contrário delega ao fallback
        if tarefasMidiaPendentes.remove(taskId) != nil {
            let tarefa = tarefasAtivas.removeValue(forKey: taskId)
            tarefa?.cancel()
            return
        }
        fallbackAssetHandler?.webView(webView, stop: urlSchemeTask)
    }

    private func executarBuscaUpstream(
        caixa: CaixaSchemeTask,
        reqUrl: URL,
        metodo: String,
        rotaInterna: String,
        rangeHeader: String?,
        ifRangeHeader: String?,
        jaTentouRenovar: Bool
    ) {
        guard tarefasMidiaPendentes.contains(caixa.id) else { return }
        guard let auth = provedorAuth(),
              let destinoUrl = URL(string: "https://\(auth.host)\(rotaInterna)") else {
            responderErroSeAtiva(caixa: caixa, status: 401)
            return
        }

        var upstream = URLRequest(url: destinoUrl)
        upstream.httpMethod = metodo
        upstream.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        upstream.setValue("Bearer \(auth.bearer)", forHTTPHeaderField: "Authorization")
        upstream.setValue(auth.assinarDpop(metodo, destinoUrl.absoluteString, auth.bearer), forHTTPHeaderField: "DPoP")
        // Repassa Range (incluindo bytes=0-1 exigido pelo AVPlayer no iOS) e If-Range
        if let rangeHeader {
            upstream.setValue(rangeHeader, forHTTPHeaderField: "Range")
        }
        if let ifRangeHeader {
            upstream.setValue(ifRangeHeader, forHTTPHeaderField: "If-Range")
        }

        let tarefa = sessao.dataTask(with: upstream) { [weak self] data, response, error in
            let httpResp = response as? HTTPURLResponse
            let statusCode = httpResp?.statusCode ?? 0
            let temErro = error != nil || httpResp == nil
            let ct = httpResp?.value(forHTTPHeaderField: "Content-Type")
            let cr = httpResp?.value(forHTTPHeaderField: "Content-Range")
            let ar = httpResp?.value(forHTTPHeaderField: "Accept-Ranges")
            let etag = httpResp?.value(forHTTPHeaderField: "ETag")

            // R2-9 / R3-1: retorna à @MainActor antes de checar tarefasMidiaPendentes ou invocar didReceive/didFinish
            Task { @MainActor [weak self] in
                guard let self, self.tarefasMidiaPendentes.contains(caixa.id) else { return }
                if temErro {
                    self.responderErroSeAtiva(caixa: caixa, status: 502)
                    return
                }

                if statusCode == 401 {
                    let corpoTexto = data.flatMap { String(data: $0, encoding: .utf8) } ?? ""
                    if corpoTexto.contains("aparelho_revogado") {
                        self.onRevogado("aparelho_revogado")
                        self.responderErroSeAtiva(caixa: caixa, status: 401)
                        return
                    }
                    if !jaTentouRenovar {
                        let resultado = await self.tentarRenovar()
                        guard self.tarefasMidiaPendentes.contains(caixa.id) else { return }
                        switch resultado {
                        case .renovado:
                            self.executarBuscaUpstream(
                                caixa: caixa,
                                reqUrl: reqUrl,
                                metodo: metodo,
                                rotaInterna: rotaInterna,
                                rangeHeader: rangeHeader,
                                ifRangeHeader: ifRangeHeader,
                                jaTentouRenovar: true
                            )
                        case .revogado:
                            self.onRevogado("aparelho_revogado")
                            self.responderErroSeAtiva(caixa: caixa, status: 401)
                        case .indisponivel:
                            self.responderErroSeAtiva(caixa: caixa, status: 401)
                        }
                        return
                    }
                    self.responderErroSeAtiva(caixa: caixa, status: 401)
                    return
                }

                let ehPrevia = reqUrl.path.hasSuffix("/previa")
                var headers: [String: String] = [
                    "X-Content-Type-Options": "nosniff",
                    "Cache-Control": "no-store",
                    "Referrer-Policy": "no-referrer",
                    "Cross-Origin-Resource-Policy": "same-origin",
                    "X-DNS-Prefetch-Control": "off",
                    "Content-Security-Policy": ehPrevia ? Self.cspPrevia : Self.cspConteudo
                ]
                if let ct {
                    headers["Content-Type"] = String(ct.split(separator: ";").first ?? "application/octet-stream").trimmingCharacters(in: .whitespaces)
                }
                if let cr { headers["Content-Range"] = cr }
                if let ar { headers["Accept-Ranges"] = ar }
                if let etag,
                   !(etag.count >= 2 && etag[etag.startIndex..<etag.index(etag.startIndex, offsetBy: 2)].uppercased() == "W/") {
                    // PS-A11: preserva exclusivamente ETag forte (sem W/)
                    headers["ETag"] = etag
                }

                // R3-1 / R4-1: se HTTPURLResponse falhar, finaliza e remove de tarefasMidiaPendentes com 502
                guard let resp = HTTPURLResponse(url: reqUrl, statusCode: statusCode, httpVersion: "HTTP/1.1", headerFields: headers) else {
                    self.responderErroSeAtiva(caixa: caixa, status: 502)
                    return
                }
                guard self.tarefasMidiaPendentes.remove(caixa.id) != nil else {
                    return
                }
                self.tarefasAtivas.removeValue(forKey: caixa.id)
                caixa.task.didReceive(resp)
                if metodo != "HEAD", let body = data {
                    caixa.task.didReceive(body)
                }
                caixa.task.didFinish()
            }
        }
        tarefasAtivas[caixa.id] = tarefa
        tarefa.resume()
    }

    private func responderErroSeAtiva(caixa: CaixaSchemeTask, status: Int) {
        guard tarefasMidiaPendentes.remove(caixa.id) != nil else { return }
        tarefasAtivas.removeValue(forKey: caixa.id)
        responderErroImediato(task: caixa.task, status: status)
    }

    private func responderErroImediato(task: any WKURLSchemeTask, status: Int) {
        let url = task.request.url ?? URL(string: "capacitor://localhost/")!
        guard let resp = HTTPURLResponse(
            url: url,
            statusCode: status,
            httpVersion: "HTTP/1.1",
            headerFields: [
                "X-Content-Type-Options": "nosniff",
                "Cache-Control": "no-store",
                "Referrer-Policy": "no-referrer",
                "Cross-Origin-Resource-Policy": "same-origin",
                "X-DNS-Prefetch-Control": "off",
                "Content-Security-Policy": Self.cspConteudo
            ]
        ) else { return }
        task.didReceive(resp)
        task.didFinish()
    }
}

/// Proxy `WKNavigationDelegate` + `WKUIDelegate` endurecido (R2-3 / R2-4 / Sec-W1 / Sec-W2):
///
/// - **R2-3 (WKUIDelegate):** fecha o bypass síncrono `window.prompt` de `CapacitorCookies.get`/`set` no
///   `WebViewDelegationHandler` do Capacitor 8, recusando qualquer prompt relacionado a `CapacitorCookies`
///   ou `CapacitorHttp` sem jamais invocar `CapacitorCookieManager`.
/// - **R2-4 (WKNavigationDelegate):** aplica `UrlGuardaIOS` + `SFSafariViewController` em `decidePolicyFor`
///   e encaminha todos os callbacks de ciclo de vida do Capacitor (`didStartProvisionalNavigation`, `didCommit`,
///   `didFinish`, `didFail*`, `webViewWebContentProcessDidTerminate`, `requestMediaCapturePermissionFor`) ao
///   `WebViewDelegationHandler` original preservado.
@MainActor
public final class OrquestradorWebViewDelegateProxy: NSObject, WKNavigationDelegate, WKUIDelegate {
    private weak var ponte: OrquestradorBridgePlugin?
    private let navigationDelegateOriginal: (any WKNavigationDelegate)?
    private let uiDelegateOriginal: (any WKUIDelegate)?

    public init(
        ponte: OrquestradorBridgePlugin,
        navigationDelegateOriginal: (any WKNavigationDelegate)?,
        uiDelegateOriginal: (any WKUIDelegate)?
    ) {
        self.ponte = ponte
        self.navigationDelegateOriginal = navigationDelegateOriginal
        self.uiDelegateOriginal = uiDelegateOriginal
    }

    /// R2-3: detecta qualquer tentativa de acionar `CapacitorCookies.get`/`set` (ou `CapacitorHttp`) via `window.prompt`.
    public static func promptTentaAcessarPluginBloqueado(_ prompt: String) -> Bool {
        let low = prompt.lowercased()
        if low.contains("capacitorcookies.") || low.contains("capacitorcookies") || low.contains("capacitorhttp") {
            return true
        }
        if let data = prompt.data(using: .utf8),
           let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let tipo = (json["type"] as? String)?.lowercased(),
           tipo.contains("capacitorcookies") || tipo.contains("capacitorhttp") {
            return true
        }
        return false
    }

    // MARK: - WKUIDelegate (R2-3 + R2-4)

    public func webView(
        _ webView: WKWebView,
        runJavaScriptTextInputPanelWithPrompt prompt: String,
        defaultText: String?,
        initiatedByFrame frame: WKFrameInfo,
        completionHandler: @escaping @MainActor (String?) -> Void
    ) {
        // R2-3: fecha bypass síncrono de CapacitorCookies no WebViewDelegationHandler sem tocar em CapacitorCookieManager
        if Self.promptTentaAcessarPluginBloqueado(prompt) {
            completionHandler(nil)
            return
        }
        if let original = uiDelegateOriginal,
           original.webView?(
               webView,
               runJavaScriptTextInputPanelWithPrompt: prompt,
               defaultText: defaultText,
               initiatedByFrame: frame,
               completionHandler: completionHandler
           ) != nil {
            return
        }
        completionHandler(nil)
    }

    public func webView(
        _ webView: WKWebView,
        runJavaScriptAlertPanelWithMessage message: String,
        initiatedByFrame frame: WKFrameInfo,
        completionHandler: @escaping @MainActor () -> Void
    ) {
        if let original = uiDelegateOriginal,
           original.webView?(webView, runJavaScriptAlertPanelWithMessage: message, initiatedByFrame: frame, completionHandler: completionHandler) != nil {
            return
        }
        completionHandler()
    }

    public func webView(
        _ webView: WKWebView,
        runJavaScriptConfirmPanelWithMessage message: String,
        initiatedByFrame frame: WKFrameInfo,
        completionHandler: @escaping @MainActor (Bool) -> Void
    ) {
        if let original = uiDelegateOriginal,
           original.webView?(webView, runJavaScriptConfirmPanelWithMessage: message, initiatedByFrame: frame, completionHandler: completionHandler) != nil {
            return
        }
        completionHandler(false)
    }

    public func webView(
        _ webView: WKWebView,
        createWebViewWith configuration: WKWebViewConfiguration,
        for navigationAction: WKNavigationAction,
        windowFeatures: WKWindowFeatures
    ) -> WKWebView? {
        if let url = navigationAction.request.url {
            ponte?.avaliarEabrirUrlExternaSeValida(url)
        }
        return nil
    }

    @available(iOS 15.0, *)
    public func webView(
        _ webView: WKWebView,
        requestMediaCapturePermissionFor origin: WKSecurityOrigin,
        initiatedByFrame frame: WKFrameInfo,
        type: WKMediaCaptureType,
        decisionHandler: @escaping @MainActor (WKPermissionDecision) -> Void
    ) {
        if let original = uiDelegateOriginal,
           original.webView?(
               webView,
               requestMediaCapturePermissionFor: origin,
               initiatedByFrame: frame,
               type: type,
               decisionHandler: decisionHandler
           ) != nil {
            return
        }
        decisionHandler(.prompt)
    }

    // MARK: - WKNavigationDelegate (R2-4 + Sec-W1 / Sec-W2)

    public func webView(
        _ webView: WKWebView,
        decidePolicyFor navigationAction: WKNavigationAction,
        decisionHandler: @escaping @MainActor (WKNavigationActionPolicy) -> Void
    ) {
        guard let url = navigationAction.request.url else {
            decisionHandler(.cancel)
            return
        }
        let esquema = (url.scheme ?? "").lowercased()
        let host = (url.host ?? "").lowercased()

        // R2-2 / R3: permite somente origem local exata capacitor://localhost sem porta (validando allowlist em /_nucleo_midia/*)
        if esquema == OrquestradorMidiaSchemeHandler.esquemaLocal && host == "localhost" && url.port == nil {
            if OrquestradorMidiaSchemeHandler.ehRequisicaoMidiaLocal(url) {
                guard let rota = OrquestradorMidiaSchemeHandler.extrairRotaMidia(url),
                      UrlGuardaIOS.validarRotaMidiaLocal(rota) else {
                    decisionHandler(.cancel)
                    return
                }
            }
            if let original = navigationDelegateOriginal,
               original.webView?(webView, decidePolicyFor: navigationAction, decisionHandler: decisionHandler) != nil {
                return
            }
            decisionHandler(.allow)
            return
        }

        // Qualquer outra URL nunca navega dentro da WKWebView; se HTTPS válido, abre em SFSafariViewController
        ponte?.avaliarEabrirUrlExternaSeValida(url)
        decisionHandler(.cancel)
    }

    public func webView(_ webView: WKWebView, didStartProvisionalNavigation navigation: WKNavigation!) {
        navigationDelegateOriginal?.webView?(webView, didStartProvisionalNavigation: navigation)
    }

    public func webView(_ webView: WKWebView, didCommit navigation: WKNavigation!) {
        navigationDelegateOriginal?.webView?(webView, didCommit: navigation)
    }

    public func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        navigationDelegateOriginal?.webView?(webView, didFinish: navigation)
    }

    public func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: any Error) {
        navigationDelegateOriginal?.webView?(webView, didFail: navigation, withError: error)
    }

    public func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: any Error) {
        navigationDelegateOriginal?.webView?(webView, didFailProvisionalNavigation: navigation, withError: error)
    }

    public func webViewWebContentProcessDidTerminate(_ webView: WKWebView) {
        navigationDelegateOriginal?.webViewWebContentProcessDidTerminate?(webView)
    }
}

/// CM-40.4 / R1-MOB-04: sobrescreve fail-closed o plugin nativo `CapacitorHttp` no bridge do Capacitor iOS.
@objc(CapacitorHttpBloqueadoPlugin)
public final class CapacitorHttpBloqueadoPlugin: CAPPlugin, CAPBridgedPlugin {
    public let identifier = "CapacitorHttpBloqueadoPlugin"
    public let jsName = "CapacitorHttp"
    public let pluginMethods: [CAPPluginMethod] = [
        CAPPluginMethod(name: "request", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "get", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "post", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "put", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "patch", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "delete", returnType: CAPPluginReturnPromise)
    ]

    private func recusar(_ call: CAPPluginCall) {
        call.reject("CM-40.4: CapacitorHttp bloqueado pela allowlist nativa.", "permissao_negada")
    }

    @objc public func request(_ call: CAPPluginCall) { recusar(call) }
    @objc public func get(_ call: CAPPluginCall) { recusar(call) }
    @objc public func post(_ call: CAPPluginCall) { recusar(call) }
    @objc public func put(_ call: CAPPluginCall) { recusar(call) }
    @objc public func patch(_ call: CAPPluginCall) { recusar(call) }
    @objc public func delete(_ call: CAPPluginCall) { recusar(call) }
}

/// CM-40.4 / R1-MOB-04: sobrescreve fail-closed o plugin nativo `CapacitorCookies` no bridge do Capacitor iOS.
@objc(CapacitorCookiesBloqueadoPlugin)
public final class CapacitorCookiesBloqueadoPlugin: CAPPlugin, CAPBridgedPlugin {
    public let identifier = "CapacitorCookiesBloqueadoPlugin"
    public let jsName = "CapacitorCookies"
    public let pluginMethods: [CAPPluginMethod] = [
        CAPPluginMethod(name: "getCookies", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "setCookie", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "deleteCookie", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "clearCookies", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "clearAllCookies", returnType: CAPPluginReturnPromise)
    ]

    private func recusar(_ call: CAPPluginCall) {
        call.reject("CM-40.4: CapacitorCookies bloqueado pela allowlist nativa.", "permissao_negada")
    }

    @objc public func getCookies(_ call: CAPPluginCall) { recusar(call) }
    @objc public func setCookie(_ call: CAPPluginCall) { recusar(call) }
    @objc public func deleteCookie(_ call: CAPPluginCall) { recusar(call) }
    @objc public func clearCookies(_ call: CAPPluginCall) { recusar(call) }
    @objc public func clearAllCookies(_ call: CAPPluginCall) { recusar(call) }
}

/// ViewController principal da casca iOS (R2-2 / R2-3 / R2-4):
///
/// - **R2-2:** envolve o `WebViewAssetHandler` do esquema `"capacitor"` dentro de `webView(with:configuration:)`
///   construindo uma `WKWebViewConfiguration` limpa que delega assets `www/` ao handler original e intercepta
///   `capacitor://localhost/_nucleo_midia/*` na mesma origem (sem `NSInvalidArgumentException` e sem esquema cross-origin).
/// - **R2-3 / R2-4:** registra `pontePlugin`, `httpBloqueado` e `cookiesBloqueado` em `capacitorDidLoad()` —
///   que dispara `pontePlugin.load()` **sincronamente** na Main Thread antes de `viewDidLoad()` / `loadWebView()`.
/// - Encaminha Universal Links verificados para a instância ativa de `OrquestradorBridgePlugin` (Sec-W6 / R1-MOB-15).
@MainActor
public final class OrquestradorBridgeViewController: CAPBridgeViewController {
    private let pontePlugin = OrquestradorBridgePlugin()
    private let httpBloqueado = CapacitorHttpBloqueadoPlugin()
    private let cookiesBloqueado = CapacitorCookiesBloqueadoPlugin()
    private var midiaSchemeHandler: OrquestradorMidiaSchemeHandler?

    public override func webView(with frame: CGRect, configuration: WKWebViewConfiguration) -> WKWebView {
        // R2-2: captura o WebViewAssetHandler já registrado pelo Capacitor no esquema "capacitor"
        let esquema = OrquestradorMidiaSchemeHandler.esquemaLocal
        let fallbackAssetHandler = configuration.urlSchemeHandler(forURLScheme: esquema)

        // Cria nova WKWebViewConfiguration para registrar o handler envoltório no mesmo esquema "capacitor"
        // sem disparar NSInvalidArgumentException por duplicidade no WKWebViewConfiguration anterior.
        let configEndurecida = WKWebViewConfiguration()
        configEndurecida.userContentController = configuration.userContentController
        configEndurecida.websiteDataStore = configuration.websiteDataStore
        configEndurecida.processPool = configuration.processPool
        configEndurecida.preferences = configuration.preferences
        configEndurecida.defaultWebpagePreferences = configuration.defaultWebpagePreferences
        configEndurecida.allowsInlineMediaPlayback = configuration.allowsInlineMediaPlayback
        configEndurecida.mediaTypesRequiringUserActionForPlayback = configuration.mediaTypesRequiringUserActionForPlayback
        configEndurecida.suppressesIncrementalRendering = configuration.suppressesIncrementalRendering
        configEndurecida.applicationNameForUserAgent = configuration.applicationNameForUserAgent

        // Sec-W9: já trava file:// na configuração antes da criação do WKWebView
        configEndurecida.preferences.setValue(false, forKey: "allowFileAccessFromFileURLs")
        configEndurecida.setValue(false, forKey: "allowUniversalAccessFromFileURLs")
        HTTPCookieStorage.shared.cookieAcceptPolicy = .never

        let handler = OrquestradorMidiaSchemeHandler(
            fallbackAssetHandler: fallbackAssetHandler,
            provedorAuth: { [weak pontePlugin] in
                pontePlugin?.obterCredenciaisMidia()
            },
            tentarRenovar: { [weak pontePlugin] in
                guard let pontePlugin else { return .indisponivel }
                return await pontePlugin.tentarRotacionarRefreshToken()
            },
            onRevogado: { [weak pontePlugin] motivo in
                pontePlugin?.tratarRevogacaoConfirmada(motivo: motivo)
            }
        )
        self.midiaSchemeHandler = handler
        configEndurecida.setURLSchemeHandler(handler, forURLScheme: esquema)

        return super.webView(with: frame, configuration: configEndurecida)
    }

    public override func capacitorDidLoad() {
        super.capacitorDidLoad()
        HTTPCookieStorage.shared.cookieAcceptPolicy = .never
        bridge?.registerPluginInstance(pontePlugin)
        bridge?.registerPluginInstance(httpBloqueado)
        bridge?.registerPluginInstance(cookiesBloqueado)
        // R2-4: garante endurecimento síncrono antes de viewDidLoad() -> loadWebView()
        pontePlugin.garantirEndurecimentoSincrono()
    }

    public func receberUniversalLink(_ userActivity: NSUserActivity) -> Bool {
        return pontePlugin.processarUniversalLink(userActivity)
    }
}

/// Wrapper `@MainActor` dedicado para `WKScriptMessageHandlerWithReply` (R3-2 / Swift 6 strict concurrency).
/// Mantém `OrquestradorBridgePlugin` `nonisolated` para compatibilidade com `CAPPlugin`/`CAPBridgedPlugin`,
/// trafegando payloads exclusivamente como `Data` (`Sendable`) na fronteira `@MainActor` <-> `nonisolated`.
@MainActor
private final class OrquestradorCanalScriptHandler: NSObject, WKScriptMessageHandlerWithReply {
    private weak var ponte: OrquestradorBridgePlugin?

    init(ponte: OrquestradorBridgePlugin) {
        self.ponte = ponte
    }

    /// Sec-W3 / CM-42.1: verifica frameInfo.isMainFrame && securityOrigin exata (protocolo, host e porta 0) em toda mensagem.
    func userContentController(
        _ userContentController: WKUserContentController,
        didReceive message: WKScriptMessage
    ) async -> (Any?, String?) {
        let origin = message.frameInfo.securityOrigin
        guard message.frameInfo.isMainFrame,
              origin.protocol == OrquestradorMidiaSchemeHandler.esquemaLocal,
              origin.host == "localhost",
              origin.port == 0 else {
            return (nil, "origem_ou_quadro_proibido")
        }
        guard let body = message.body as? [String: Any] else {
            return (nil, "payload_invalido")
        }
        let pluginAlvo = (body["plugin"] as? String) ?? "OrquestradorBridge"
        guard OrquestradorBridgePlugin.validarPluginAutorizado(pluginAlvo) else {
            return (nil, "permissao_negada")
        }
        let metodo = (body["metodo"] as? String) ?? ""
        let argsObj = (body["args"] as? [String: Any]) ?? [:]
        // R4-1: valida antes de JSONSerialization para evitar NSInvalidArgumentException Obj-C (NSDate/NaN/Infinity)
        guard JSONSerialization.isValidJSONObject(argsObj),
              let argsData = OrquestradorBridgePlugin.serializarJsonSeguro(argsObj) else {
            return (nil, "payload_invalido")
        }
        guard let ponte else {
            return (nil, "ponte_indisponivel")
        }
        let (respData, erro) = await ponte.despacharMetodo(metodo: metodo, argsData: argsData)
        if let erro {
            return (nil, erro)
        }
        if let respData,
           let obj = try? JSONSerialization.jsonObject(with: respData) {
            return (obj, nil)
        }
        return (["ok": true], nil)
    }
}

/// Plugin nativo canônico da casca iOS (W-122 / CM-40.4 / CM-42 / Sec-W1..Sec-W10 / R2-2..R2-9 / R3-1..R3-2).
///
/// - `nonisolated` (conformidade `WKScriptMessageHandlerWithReply` extraída para `OrquestradorCanalScriptHandler` `@MainActor`, R3-2).
/// - Inicialização síncrona na Main Thread em `load()`/`capacitorDidLoad()` antes do 1º `loadWebView()` (R2-4).
/// - Proxy `OrquestradorWebViewDelegateProxy` preservando `WebViewDelegationHandler` e fechando `CapacitorCookies` via `prompt` (R2-3 / R2-4).
/// - `WKContentWorld` dedicado + `WKUserScript` ligado ao barramento de eventos `orq:ponte:req`/`orq:ponte:resp` + `frameInfo.isMainFrame && securityOrigin` (Sec-W3 / R2-4).
/// - Keychain `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` + App Group para `avisos:ler`; Nível 3 só pela Passkey.
/// - Cobertura opaca no app switcher + `UIScreen.isCaptured` + `UIPasteboard` `localOnly <= 120s` (Sec-W8).
@objc(OrquestradorBridgePlugin)
public class OrquestradorBridgePlugin: CAPPlugin, CAPBridgedPlugin, @unchecked Sendable {
    public let identifier = "OrquestradorBridgePlugin"
    public let jsName = "OrquestradorBridge"
    /// Nome do produto que a pessoa vê; igual ao `CFBundleDisplayName` do Info.plist (a suíte confere).
    public static let nomeProduto = "CorpPane"
    public let pluginMethods: [CAPPluginMethod] = [
        CAPPluginMethod(name: "invocar", returnType: CAPPluginReturnPromise)
    ]

    @MainActor public static let mundoConteudoPonte = WKContentWorld.world(name: "orquestrador.ponte.v1")
    public static let allowlistPlugins: Set<String> = ["OrquestradorBridge"]
    public static let pluginsBloqueados: Set<String> = ["CapacitorHttp", "CapacitorCookies"]
    public static let metodosHttpPermitidos: Set<String> = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]
    public static let origensEntradaPermitidas: Set<String> = ["app", "notificacao", "fila_offline", "ditado", "compartilhar"]

    private static let servicoKeychain = "com.orquestrador.mobile.cofre.v1"
    public static let servicoKeychainAvisos = "com.orquestrador.mobile.avisos.v1"
    public static let accessGroupKeychain = "group.com.orquestrador.mobile"
    private static let grupoApp = "group.com.orquestrador.mobile"
    // : o iPhone não cria mais chave de Nível 3; a tag fica só para o `sair` apagar a de versões antigas.
    private static let tagChaveNivel3 = "com.orquestrador.mobile.nivel3.se.v1"
    private static let tagChaveDpop = "com.orquestrador.mobile.dpop.v1"
    private static let ttlClipboardMaxSegundos: TimeInterval = 120

    private actor CoordenadorRefresh {
        private var emAndamento: Task<OrquestradorMidiaSchemeHandler.ResultadoRenovacao, Never>?

        func executar(_ operacao: @escaping @Sendable () async -> OrquestradorMidiaSchemeHandler.ResultadoRenovacao) async -> OrquestradorMidiaSchemeHandler.ResultadoRenovacao {
            if let atual = emAndamento {
                return await atual.value
            }
            let nova = Task { await operacao() }
            emAndamento = nova
            let resultado = await nova.value
            emAndamento = nil
            return resultado
        }
    }

    private let coordenadorRefresh = CoordenadorRefresh()
    private let sessaoRede: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.httpShouldSetCookies = false
        config.httpCookieAcceptPolicy = .never
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        return URLSession(configuration: config, delegate: RedirecionamentoBloqueadoDelegate(), delegateQueue: nil)
    }()

    @MainActor private var endurecimentoAplicado = false
    @MainActor private var delegateProxy: OrquestradorWebViewDelegateProxy?
    @MainActor private var canalScriptHandler: OrquestradorCanalScriptHandler?
    @MainActor private var telaSeguraAtiva = false
    @MainActor private var coberturaPrivacidadeView: UIView?

    public override func load() {
        super.load()
        // R2-4: executa de forma síncrona na Main Thread ANTES de loadWebView() (sem Task atrasado)
        if Thread.isMainThread {
            MainActor.assumeIsolated {
                self.garantirEndurecimentoSincrono()
            }
        } else {
            DispatchQueue.main.sync {
                MainActor.assumeIsolated {
                    self.garantirEndurecimentoSincrono()
                }
            }
        }
        registrarCategoriasNotificacao()
    }

    @MainActor
    internal func garantirEndurecimentoSincrono() {
        guard !endurecimentoAplicado else { return }
        endurecimentoAplicado = true
        configurarEndurecimentoWebView()
        registrarObservadoresPrivacidade()
    }

    /// CM-40.4 / Sec-W5: valida lista fechada de plugins bloqueando CapacitorHttp e CapacitorCookies.
    public static func validarPluginAutorizado(_ nome: String) -> Bool {
        if pluginsBloqueados.contains(nome) { return false }
        return allowlistPlugins.contains(nome)
    }

    /// R4-1: toda serialização JSON no iOS passa por `JSONSerialization.isValidJSONObject`,
    /// impedindo exceção Objective-C `NSInvalidArgumentException` não capturável por `try?`.
    internal static func serializarJsonSeguro(_ obj: Any) -> Data? {
        guard JSONSerialization.isValidJSONObject(obj) else { return nil }
        return try? JSONSerialization.data(withJSONObject: obj)
    }

    /// R1-MOB-04 / R1-MOB-13 / R2-9 / R3-2 / R4-1: ponto de entrada Capacitor registrado em `pluginMethods` (`invocar`),
    /// usando a fronteira unificada `despacharMetodo(metodo:argsData:) async -> (Data?, String?)` (`Sendable`).
    @objc public func invocar(_ call: CAPPluginCall) {
        let pluginAlvo = call.getString("plugin") ?? "OrquestradorBridge"
        guard Self.validarPluginAutorizado(pluginAlvo) else {
            call.reject("CM-40.4: plugin bloqueado pela allowlist nativa.", "permissao_negada")
            return
        }
        guard let metodo = call.getString("metodo"), !metodo.isEmpty else {
            call.reject("Método obrigatório ausente.", "metodo_desconhecido")
            return
        }
        let argsObj = call.getObject("args") ?? [:]
        guard JSONSerialization.isValidJSONObject(argsObj),
              let argsData = Self.serializarJsonSeguro(argsObj) else {
            call.reject("Payload de argumentos inválido.", "payload_invalido")
            return
        }
        let caixaCall = CaixaPluginCall(call)

        Task { [weak self] in
            guard let self else {
                await MainActor.run { caixaCall.call.reject("Ponte indisponível.", "ponte_indisponivel") }
                return
            }
            let (respData, erro) = await self.despacharMetodo(metodo: metodo, argsData: argsData)
            await MainActor.run {
                if let erro {
                    caixaCall.call.reject(erro, erro)
                } else if let respData,
                          let dict = try? JSONSerialization.jsonObject(with: respData) as? [String: Any] {
                    caixaCall.call.resolve(dict)
                } else {
                    caixaCall.call.resolve(["ok": true])
                }
            }
        }
    }

    @MainActor
    private func configurarEndurecimentoWebView() {
        guard let webView = self.webView else { return }

        // Sec-W7 / CM-44.1: isInspectable estritamente false em release (antes do 1º loadWebView)
        #if DEBUG
        if #available(iOS 16.4, *) {
            webView.isInspectable = true
        }
        #else
        if #available(iOS 16.4, *) {
            webView.isInspectable = false
        }
        #endif

        // Sec-W9 / CM-43.3: desabilita acesso a file:// nas preferências da WKWebView
        webView.configuration.preferences.setValue(false, forKey: "allowFileAccessFromFileURLs")
        webView.configuration.setValue(false, forKey: "allowUniversalAccessFromFileURLs")

        // R2-3 / R2-4: envolve navigationDelegate e uiDelegate originais (WebViewDelegationHandler) em proxy
        let navOriginal = webView.navigationDelegate
        let uiOriginal = webView.uiDelegate
        let proxy = OrquestradorWebViewDelegateProxy(
            ponte: self,
            navigationDelegateOriginal: navOriginal,
            uiDelegateOriginal: uiOriginal
        )
        self.delegateProxy = proxy
        webView.navigationDelegate = proxy
        webView.uiDelegate = proxy

        // Sec-W3 / CM-42.1 / R2-4 / R3-2: registra wrapper @MainActor e script de eventos em WKContentWorld isolado
        let ucc = webView.configuration.userContentController
        let handlerCanal = OrquestradorCanalScriptHandler(ponte: self)
        self.canalScriptHandler = handlerCanal
        ucc.removeScriptMessageHandler(forName: "orquestradorNativoCanal", contentWorld: Self.mundoConteudoPonte)
        ucc.addScriptMessageHandler(
            handlerCanal,
            contentWorld: Self.mundoConteudoPonte,
            name: "orquestradorNativoCanal"
        )
        // O script roda exclusivamente em mundoConteudoPonte (mantendo messageHandlers.orquestradorNativoCanal
        // inacessível ao WKContentWorld.page) e liga chamadas estruturadas via CustomEvent apenas na origem canônica.
        let scriptMundoIsolado = """
        (function(){
          'use strict';
          if (window !== window.top) return;
          if (location.protocol !== 'capacitor:' || location.hostname !== 'localhost') return;
          var h = window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.orquestradorNativoCanal;
          if (!h || typeof window.addEventListener !== 'function') return;
          window.addEventListener('orq:ponte:req', function(ev) {
            var det = ev && ev.detail;
            if (!det || typeof det.id !== 'string' || typeof det.metodo !== 'string') return;
            Promise.resolve(h.postMessage({ plugin: det.plugin || 'OrquestradorBridge', metodo: det.metodo, args: det.args || {} }))
              .then(function(dados) {
                window.dispatchEvent(new CustomEvent('orq:ponte:resp', { detail: { id: det.id, ok: true, dados: dados } }));
              })
              .catch(function(err) {
                window.dispatchEvent(new CustomEvent('orq:ponte:resp', { detail: { id: det.id, ok: false, erro: String(err && err.message || err || 'erro_ponte') } }));
              });
          }, false);
        })();
        """
        let userScript = WKUserScript(
            source: scriptMundoIsolado,
            injectionTime: .atDocumentStart,
            forMainFrameOnly: true,
            in: Self.mundoConteudoPonte
        )
        ucc.addUserScript(userScript)
    }

    /// Avalia script interno exclusivamente no WKContentWorld isolado da ponte (R2-4).
    @MainActor
    public func avaliarNoMundoIsolado(_ script: String) {
        webView?.evaluateJavaScript(script, in: nil, in: Self.mundoConteudoPonte, completionHandler: nil)
    }

    /// Avalia uma URL não-local com UrlGuardaIOS e, se HTTPS válido, abre em SFSafariViewController.
    @MainActor
    internal func avaliarEabrirUrlExternaSeValida(_ url: URL) {
        let hostPareado = lerKeychain(conta: "host_base")
        let decisao: UrlGuardaIOS.ResultadoUrl
        if let hostPareado, !hostPareado.isEmpty {
            let interna = UrlGuardaIOS.validarUrlPermitida(url.absoluteString, hostsPermitidos: [hostPareado])
            decisao = interna.permitida ? interna : UrlGuardaIOS.validarUrlExterna(url.absoluteString)
        } else {
            decisao = UrlGuardaIOS.validarUrlExterna(url.absoluteString)
        }
        if decisao.permitida, let urlSegura = decisao.urlNormalizada {
            abrirEmSafariViewController(urlSegura)
        }
    }

    /// Sec-W6 / R1-MOB-15 / R2-7: recebe Universal Links HTTPS verificados preservando query e #rascunho=<id>,
    /// usando `retainUntilConsumed: true` para não perder deep link na partida a frio.
    public func processarUniversalLink(_ userActivity: NSUserActivity) -> Bool {
        guard userActivity.activityType == NSUserActivityTypeBrowsingWeb,
              let url = userActivity.webpageURL,
              let hostPareado = lerKeychain(conta: "host_base"),
              !hostPareado.isEmpty else {
            return false
        }
        let decisao = UrlGuardaIOS.validarUrlPermitida(url.absoluteString, hostsPermitidos: [hostPareado])
        guard decisao.permitida,
              let comps = URLComponents(url: url, resolvingAgainstBaseURL: false) else {
            return false
        }
        var caminhoCompleto = comps.percentEncodedPath
        if let q = comps.percentEncodedQuery, !q.isEmpty {
            caminhoCompleto += "?\(q)"
        }
        if let f = comps.percentEncodedFragment, !f.isEmpty {
            caminhoCompleto += "#\(f)"
        }
        guard let rotaSegura = UrlGuardaIOS.validarCaminhoDeepLink(caminhoCompleto) else {
            return false
        }
        notifyListeners("push:abrir", data: ["rota_destino": rotaSegura], retainUntilConsumed: true)
        return true
    }

    /// W-129 / R2-7: notifica chegada de arquivos compartilhados retendo o evento até consumo pelo JS (cold start).
    public func emitirShareRecebido(quantidade: Int) {
        notifyListeners("share:recebido", data: ["quantidade": max(0, quantidade)], retainUntilConsumed: true)
    }

    internal func obterCredenciaisMidia() -> OrquestradorMidiaSchemeHandler.CredenciaisMidia? {
        guard let host = lerKeychain(conta: "host_base"),
              let bearer = lerKeychain(conta: "access_token") else {
            return nil
        }
        return OrquestradorMidiaSchemeHandler.CredenciaisMidia(
            host: host,
            bearer: bearer,
            assinarDpop: { [weak self] htm, htu, tok in
                self?.assinarProvaDpop(htm: htm, htu: htu, tokenVinculado: tok) ?? ""
            }
        )
    }

    internal func tratarRevogacaoConfirmada(motivo: String) {
        limparEstadoSensivelLocal()
        notifyListeners("app:sessao_revogada", data: ["motivo": motivo], retainUntilConsumed: true)
    }

    /// Rotação silenciosa coalescida via POST /api/v1/aparelhos/renovar em 401 de access_token expirado (R1-MOB-16).
    /// Só revoga o cofre local se o servidor devolver explicitamente `aparelho_revogado`.
    internal func tentarRotacionarRefreshToken() async -> OrquestradorMidiaSchemeHandler.ResultadoRenovacao {
        return await coordenadorRefresh.executar { [weak self] in
            guard let self else { return .indisponivel }
            return await self.executarRotacaoRefreshTokenUnica()
        }
    }

    private func executarRotacaoRefreshTokenUnica() async -> OrquestradorMidiaSchemeHandler.ResultadoRenovacao {
        guard let host = lerKeychain(conta: "host_base"),
              let refresh = lerKeychain(conta: "refresh_token"),
              !refresh.isEmpty,
              let url = URL(string: "https://\(host)/api/v1/aparelhos/renovar") else {
            return .indisponivel
        }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue(assinarProvaDpop(htm: "POST", htu: url.absoluteString, tokenVinculado: refresh), forHTTPHeaderField: "DPoP")
        req.httpBody = Self.serializarJsonSeguro(["refresh_token": refresh])

        guard let (dados, resp) = try? await sessaoRede.data(for: req),
              let http = resp as? HTTPURLResponse else {
            return .indisponivel
        }
        if http.statusCode == 401 || http.statusCode == 403 {
            let txt = String(data: dados, encoding: .utf8) ?? ""
            return txt.contains("aparelho_revogado") ? .revogado : .indisponivel
        }
        guard (200...299).contains(http.statusCode),
              let json = try? JSONSerialization.jsonObject(with: dados) as? [String: Any],
              let novoAccess = json["access_token"] as? String,
              !novoAccess.isEmpty else {
            return .indisponivel
        }
        gravarKeychain(conta: "access_token", valor: novoAccess)
        if let novoRefresh = json["refresh_token"] as? String, !novoRefresh.isEmpty {
            gravarKeychain(conta: "refresh_token", valor: novoRefresh)
        }
        return .renovado
    }

    /// R3-2: fronteira unificada 100% `Sendable` (`Data`) entre `@MainActor` (`invocar` e `OrquestradorCanalScriptHandler`)
    /// e o despacho `nonisolated` do plugin sob Swift 6 strict concurrency.
    internal func despacharMetodo(metodo: String, argsData: Data) async -> (Data?, String?) {
        let args = (try? JSONSerialization.jsonObject(with: argsData) as? [String: Any]) ?? [:]
        let (dados, erro) = await despacharMetodoDict(metodo: metodo, args: args)
        if let erro {
            return (nil, erro)
        }
        let objetoJson: Any = (dados as? [String: Any]) ?? ["dados": dados ?? NSNull()]
        guard JSONSerialization.isValidJSONObject(objetoJson),
              let respData = Self.serializarJsonSeguro(objetoJson) else {
            return (nil, "resposta_invalida")
        }
        return (respData, nil)
    }

    private func despacharMetodoDict(metodo: String, args: [String: Any]) async -> (Any?, String?) {
        switch metodo {
        case "auth.estadoSessao":
            // W-122: devolve exclusivamente metadados não secretos (zero token; NSNull seguro para JSONSerialization)
            let temToken = lerKeychain(conta: "access_token") != nil
            return ([
                "autenticado": temToken,
                "aparelho_id": lerKeychain(conta: "aparelho_id") ?? NSNull(),
                "escopo": lerKeychain(conta: "escopo") ?? NSNull(),
                "host_base": lerKeychain(conta: "host_base") ?? NSNull()
            ], nil)

        case "auth.confirmarNivel3":
            // W-122 / CM-27: aceita exclusivamente desafio_id (nunca texto vindo do JS)
            let desafioId = (args["desafio_id"] as? String) ?? ""
            guard UrlGuardaIOS.validarDesafioId(desafioId) else {
                return (nil, "desafio_invalido")
            }
            let tentativa = (args["tentativa"] as? String) ?? ""
            guard Nivel3Contrato.tentativaValida(tentativa) else {
                return (nil, "desafio_invalido")
            }
            let res = confirmarNivel3(desafioId: desafioId, tentativa: tentativa)
            return (res, nil)

        case "auth.cancelarNivel3":
            let ok = cancelarNivel3(desafioId: (args["desafio_id"] as? String) ?? "", tentativa: (args["tentativa"] as? String) ?? "")
            return (["ok": ok], nil)

        case "auth.sair":
            await sair()
            return (["ok": true], nil)

        case "privacidade.definirTelaSegura":
            let ativa = (args["ativa"] as? Bool) ?? false
            await MainActor.run { self.definirTelaSegura(ativa) }
            return (["ok": true, "ativa": ativa], nil)

        case "privacidade.copiarSensivel":
            let texto = (args["texto"] as? String) ?? ""
            let ttl = (args["ttl_s"] as? Int) ?? 60
            await MainActor.run { self.copiarSensivel(texto: texto, ttlSegundos: ttl) }
            return (["ok": true], nil)

        case "navegacao.abrirExterno":
            let urlStr = (args["url"] as? String) ?? ""
            let decisao = UrlGuardaIOS.validarUrlExterna(urlStr)
            guard decisao.permitida, let url = decisao.urlNormalizada else {
                return (nil, "url_bloqueada")
            }
            await MainActor.run { self.abrirEmSafariViewController(url) }
            return (["ok": true], nil)

        case "navegacao.abrirAppIsolado":
            let slug = (args["slug"] as? String) ?? ""
            guard UrlGuardaIOS.validarSlugApp(slug) else {
                return (nil, "slug_invalido")
            }
            let ok = await abrirAppIsolado(slug: slug)
            return (["ok": ok], nil)

        case "api.chamar":
            return await executarApiChamar(args: args, jaTentouRenovar: false)

        default:
            return (nil, "metodo_desconhecido")
        }
    }

    private func executarApiChamar(args: [String: Any], jaTentouRenovar: Bool) async -> (Any?, String?) {
        let rota = (args["rota"] as? String) ?? ""
        guard UrlGuardaIOS.validarRotaNativa(rota) else {
            return (nil, "rota_proibida")
        }
        let metodoHttp = ((args["metodo"] as? String) ?? "GET").uppercased()
        guard Self.metodosHttpPermitidos.contains(metodoHttp) else {
            return (nil, "metodo_http_proibido")
        }

        // CM-28.2 / R1-MOB-17: valida tipo string estrito para visto_ate_evento_id (rejeita não-string como 42)
        var vistoValidado: String? = nil
        if let brutoVisto = args["visto_ate_evento_id"], !(brutoVisto is NSNull) {
            guard let textoVisto = brutoVisto as? String,
                  UrlGuardaIOS.validarCursorVersionado(textoVisto) else {
                return (nil, "cursor_invalido")
            }
            vistoValidado = textoVisto
        }

        // CM-28.2 / R1-MOB-17: valida origem_entrada na lista fechada (nunca promove a "app")
        var origemValidada: String? = nil
        if let brutoOrigem = args["origem_entrada"], !(brutoOrigem is NSNull) {
            guard let textoOrigem = brutoOrigem as? String,
                  Self.origensEntradaPermitidas.contains(textoOrigem) else {
                return (nil, "origem_entrada_invalida")
            }
            origemValidada = textoOrigem
        }

        guard let host = lerKeychain(conta: "host_base"),
              let bearer = lerKeychain(conta: "access_token"),
              let url = URL(string: "https://\(host)\(rota)") else {
            return (nil, "nao_autenticado")
        }

        var req = URLRequest(url: url)
        req.httpMethod = metodoHttp
        req.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        req.setValue("Bearer \(bearer)", forHTTPHeaderField: "Authorization")
        req.setValue(assinarProvaDpop(htm: metodoHttp, htu: url.absoluteString, tokenVinculado: bearer), forHTTPHeaderField: "DPoP")
        // Anti-CSRF em camada (Onda 3): toda mutação manda `X-Nucleo-Acao: 1`, como o Android e o portal.
        if metodoHttp != "GET" && metodoHttp != "HEAD" {
            req.setValue("1", forHTTPHeaderField: "X-Nucleo-Acao")
        }
        if let ik = args["idempotency_key"] as? String, !ik.isEmpty {
            req.setValue(ik, forHTTPHeaderField: "Idempotency-Key")
        }

        // R1-MOB-17 / R4-1: preserva visto_ate_evento_id e origem_entrada no payload HTTP (nunca em GET/HEAD)
        // exigindo JSONSerialization.isValidJSONObject antes de serializar (rejeita escalar top-level/NaN/Date).
        if metodoHttp != "GET" && metodoHttp != "HEAD" {
            let corpoBruto = args["corpo"]
            if var corpoDict = corpoBruto as? [String: Any] {
                if let vistoValidado { corpoDict["visto_ate_evento_id"] = vistoValidado }
                if let origemValidada { corpoDict["origem_entrada"] = origemValidada }
                guard JSONSerialization.isValidJSONObject(corpoDict),
                      let bodyData = Self.serializarJsonSeguro(corpoDict) else {
                    return (nil, "corpo_invalido")
                }
                req.setValue("application/json", forHTTPHeaderField: "Content-Type")
                req.httpBody = bodyData
            } else if corpoBruto == nil || corpoBruto is NSNull {
                if vistoValidado != nil || origemValidada != nil {
                    var extras: [String: Any] = [:]
                    if let vistoValidado { extras["visto_ate_evento_id"] = vistoValidado }
                    if let origemValidada { extras["origem_entrada"] = origemValidada }
                    guard JSONSerialization.isValidJSONObject(extras),
                          let bodyData = Self.serializarJsonSeguro(extras) else {
                        return (nil, "corpo_invalido")
                    }
                    req.setValue("application/json", forHTTPHeaderField: "Content-Type")
                    req.httpBody = bodyData
                }
            } else if let corpoSeguro = corpoBruto {
                guard JSONSerialization.isValidJSONObject(corpoSeguro),
                      let bodyData = Self.serializarJsonSeguro(corpoSeguro) else {
                    return (nil, "corpo_invalido")
                }
                req.setValue("application/json", forHTTPHeaderField: "Content-Type")
                req.httpBody = bodyData
            }
        }

        guard let (dados, resp) = try? await sessaoRede.data(for: req),
              let http = resp as? HTTPURLResponse else {
            return (["ok": false, "status": 0], nil)
        }
        if http.statusCode == 401 {
            let txt = String(data: dados, encoding: .utf8) ?? ""
            if txt.contains("aparelho_revogado") {
                tratarRevogacaoConfirmada(motivo: "aparelho_revogado")
                return (["ok": false, "status": 401, "dados": ["codigo": "aparelho_revogado"]], nil)
            }
            if !jaTentouRenovar {
                let renov = await tentarRotacionarRefreshToken()
                if renov == .renovado {
                    return await executarApiChamar(args: args, jaTentouRenovar: true)
                }
                if renov == .revogado {
                    tratarRevogacaoConfirmada(motivo: "aparelho_revogado")
                    return (["ok": false, "status": 401, "dados": ["codigo": "aparelho_revogado"]], nil)
                }
            }
        }
        let parsed = try? JSONSerialization.jsonObject(with: dados)
        return ([
            "ok": (200...299).contains(http.statusCode),
            "status": http.statusCode,
            "dados": parsed ?? NSNull()
        ], nil)
    }

    // MARK: - Keychain & Secure Enclave (CM-37.2 / W-122)

    private func gravarKeychain(conta: String, valor: String, aposPrimeiroDesbloqueio: Bool = false) {
        let dados = Data(valor.utf8)
        let acessibilidade = aposPrimeiroDesbloqueio
            ? kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            : kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.servicoKeychain,
            kSecAttrAccount as String: conta
        ]
        SecItemDelete(query as CFDictionary)
        var novo = query
        novo[kSecValueData as String] = dados
        novo[kSecAttrAccessible as String] = acessibilidade
        SecItemAdd(novo as CFDictionary, nil)
    }

    /// CM-37.2 / R1-MOB-12: grava o token restrito `avisos:ler` no Keychain compartilhado pelo App Group
    /// (`kSecAttrAccessGroup`) para leitura pela NotificationServiceExtension.
    public static func gravarTokenAvisosCompartilhado(_ token: String, hostBase: String) {
        for (conta, valor) in [("token_avisos_ler", token), ("host_base", hostBase)] {
            let query: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: servicoKeychainAvisos,
                kSecAttrAccessGroup as String: accessGroupKeychain,
                kSecAttrAccount as String: conta
            ]
            SecItemDelete(query as CFDictionary)
            var novo = query
            novo[kSecValueData as String] = Data(valor.utf8)
            novo[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            SecItemAdd(novo as CFDictionary, nil)
        }
    }

    private func lerKeychain(conta: String) -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.servicoKeychain,
            kSecAttrAccount as String: conta,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var resultado: AnyObject?
        guard SecItemCopyMatching(query as CFDictionary, &resultado) == errSecSuccess,
              let dados = resultado as? Data else {
            return nil
        }
        return String(data: dados, encoding: .utf8)
    }

    ///  (decisão do Leo): no iPhone o Nível 3 é só pela Passkey. A chave do Secure Enclave com `.userPresence`
    /// não tem atestação da Apple (o App Attest atesta só a chave dele, que não aceita `SecAccessControl`), e o App
    /// Attest ficou de fora (`PROVENANCE.md`). A casca não abre biometria, não cria chave e não assina para o Nível 3:
    /// responde `metodo_aparelho_desligado`, que a tela leva para a Passkey, sem ler o desafio.
    private func confirmarNivel3(desafioId: String, tentativa: String) -> [String: Any] {
        Nivel3Contrato.respostaSoPasskey()
    }

    /// Sem biometria no Nível 3 do iPhone, não há tentativa aberta para cancelar.
    internal func cancelarNivel3(desafioId: String, tentativa: String) -> Bool {
        false
    }

    // MARK: - Isolamento Sec-W1, Privacidade Sec-W8, Armazenamento M-23

    @MainActor
    private func abrirEmSafariViewController(_ url: URL) {
        let safari = SFSafariViewController(url: url)
        safari.dismissButtonStyle = .close
        bridge?.viewController?.present(safari, animated: true)
    }

    /// CM-19.1 / R1-MOB-19: valida `slug`, envia `Idempotency-Key` + `DPoP` (`ath`) em `/bilhete`,
    /// e valida `urlLancador` com `UrlGuardaIOS.validarUrlPermitida` antes de abrir em `SFSafariViewController`.
    private func abrirAppIsolado(slug: String) async -> Bool {
        guard UrlGuardaIOS.validarSlugApp(slug),
              let host = lerKeychain(conta: "host_base"),
              let bearer = lerKeychain(conta: "access_token"),
              let urlBilhete = URL(string: "https://\(host)/api/v1/apps/\(slug)/bilhete") else {
            return false
        }
        var req = URLRequest(url: urlBilhete)
        req.httpMethod = "POST"
        req.setValue("Bearer \(bearer)", forHTTPHeaderField: "Authorization")
        req.setValue(assinarProvaDpop(htm: "POST", htu: urlBilhete.absoluteString, tokenVinculado: bearer), forHTTPHeaderField: "DPoP")
        req.setValue(UUID().uuidString, forHTTPHeaderField: "Idempotency-Key")
        // Anti-CSRF em camada (Onda 3): `/bilhete` exige `X-Nucleo-Acao: 1`, como as mutações do portal.
        req.setValue("1", forHTTPHeaderField: "X-Nucleo-Acao")
        guard let (dados, resp) = try? await sessaoRede.data(for: req),
              let http = resp as? HTTPURLResponse,
              (200...299).contains(http.statusCode),
              let json = try? JSONSerialization.jsonObject(with: dados) as? [String: Any],
              let bilhete = json["bilhete"] as? String,
              !bilhete.isEmpty else {
            return false
        }
        let urlLancadorStr = "https://\(host)/apps/\(slug)/abrir#b=\(bilhete)"
        let decisaoLancador = UrlGuardaIOS.validarUrlPermitida(urlLancadorStr, hostsPermitidos: [host])
        guard decisaoLancador.permitida, let urlLancador = decisaoLancador.urlNormalizada else {
            return false
        }
        await MainActor.run { self.abrirEmSafariViewController(urlLancador) }
        return true
    }

    /// Sec-W8 / CM-43.2: UIPasteboard localOnly + expirationDate <= 120s.
    @MainActor
    private func copiarSensivel(texto: String, ttlSegundos: Int) {
        let ttlSeguro = min(Self.ttlClipboardMaxSegundos, max(1.0, TimeInterval(ttlSegundos)))
        let expiraEm = Date().addingTimeInterval(ttlSeguro)
        UIPasteboard.general.setItems(
            [[UIPasteboard.typeAutomatic: texto]],
            options: [
                .localOnly: true,
                .expirationDate: expiraEm
            ]
        )
    }

    /// CM-37.3 / M-23: cria pasta cifrada com NSFileProtectionComplete e excluída do backup iCloud/iTunes.
    public static func prepararDiretorioCacheProtegido() throws -> URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        var dir = base.appendingPathComponent("cache_cifrado", isDirectory: true)
        try FileManager.default.createDirectory(
            at: dir,
            withIntermediateDirectories: true,
            attributes: [.protectionKey: FileProtectionType.complete]
        )
        var valores = URLResourceValues()
        valores.isExcludedFromBackup = true
        try dir.setResourceValues(valores)
        return dir
    }

    /// Swift 6 strict concurrency: despacha explicitamente para `@MainActor` dentro de closures `@Sendable`.
    @MainActor
    private func registrarObservadoresPrivacidade() {
        NotificationCenter.default.addObserver(
            forName: UIApplication.willResignActiveNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                guard let self, self.telaSeguraAtiva else { return }
                self.exibirCoberturaPrivacidade(motivo: nil)
            }
        }
        NotificationCenter.default.addObserver(
            forName: UIApplication.didBecomeActiveNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.atualizarEstadoCapturaTela()
            }
        }
        // Sec-W8 / CM-43.2: monitora UIScreen.isCaptured para ocultar segredo em gravação/espelhamento
        NotificationCenter.default.addObserver(
            forName: UIScreen.capturedDidChangeNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.atualizarEstadoCapturaTela()
            }
        }
    }

    @MainActor
    private func definirTelaSegura(_ ativa: Bool) {
        telaSeguraAtiva = ativa
        atualizarEstadoCapturaTela()
    }

    @MainActor
    private func atualizarEstadoCapturaTela() {
        if telaSeguraAtiva && UIScreen.main.isCaptured {
            exibirCoberturaPrivacidade(motivo: "Captura de tela ativa — segredo oculto por segurança.")
        } else {
            coberturaPrivacidadeView?.removeFromSuperview()
            coberturaPrivacidadeView = nil
        }
    }

    @MainActor
    private func exibirCoberturaPrivacidade(motivo: String?) {
        guard let janela = bridge?.viewController?.view.window else { return }
        coberturaPrivacidadeView?.removeFromSuperview()
        let capa = UIView(frame: janela.bounds)
        capa.backgroundColor = UIColor(red: 0.08, green: 0.08, blue: 0.07, alpha: 1.0)
        capa.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        if let aviso = motivo {
            let label = UILabel()
            label.text = aviso
            label.textColor = .white
            label.numberOfLines = 0
            label.textAlignment = .center
            label.translatesAutoresizingMaskIntoConstraints = false
            capa.addSubview(label)
            NSLayoutConstraint.activate([
                label.centerXAnchor.constraint(equalTo: capa.centerXAnchor),
                label.centerYAnchor.constraint(equalTo: capa.centerYAnchor),
                label.leadingAnchor.constraint(greaterThanOrEqualTo: capa.leadingAnchor, constant: 24),
                label.trailingAnchor.constraint(lessThanOrEqualTo: capa.trailingAnchor, constant: -24)
            ])
        }
        janela.addSubview(capa)
        coberturaPrivacidadeView = capa
    }

    /// CM-27 / W-125 / R1-MOB-12: ações Nível 0/1 exigem `.authenticationRequired`, e
    /// `hiddenPreviewsBodyPlaceholder` mantém texto neutro na tela bloqueada.
    private func registrarCategoriasNotificacao() {
        let marcarLida = UNNotificationAction(
            identifier: "NIVEL0_MARCAR_LIDA",
            title: "Marcar como lida",
            options: [.authenticationRequired]
        )
        let negar = UNNotificationAction(
            identifier: "NIVEL1_NEGAR",
            title: "Negar",
            options: [.authenticationRequired, .destructive]
        )
        let categoria = UNNotificationCategory(
            identifier: "ORQ_PENDENCIA",
            actions: [marcarLida, negar],
            intentIdentifiers: [],
            hiddenPreviewsBodyPlaceholder: "Pendência nova no \(Self.nomeProduto)",
            options: []
        )
        UNUserNotificationCenter.current().setNotificationCategories([categoria])
    }

    private func obterChaveDpopKeychain() -> P256.Signing.PrivateKey {
        if let salva = lerKeychain(conta: Self.tagChaveDpop),
           let raw = Data(base64Encoded: salva),
           let chave = try? P256.Signing.PrivateKey(rawRepresentation: raw) {
            return chave
        }
        let nova = P256.Signing.PrivateKey()
        gravarKeychain(conta: Self.tagChaveDpop, valor: nova.rawRepresentation.base64EncodedString())
        return nova
    }

    /// CM-11.2 / M-05: gera prova DPoP ES256 (rawRepresentation = IEEE P1363 64 bytes r || s)
    /// com claim obrigatório `ath = base64url(SHA-256(tokenVinculado))`.
    private func assinarProvaDpop(htm: String, htu: String, tokenVinculado: String? = nil) -> String {
        let chave = obterChaveDpopKeychain()
        func b64url(_ d: Data) -> String {
            d.base64EncodedString()
                .replacingOccurrences(of: "+", with: "-")
                .replacingOccurrences(of: "/", with: "_")
                .replacingOccurrences(of: "=", with: "")
        }
        let headerObj: [String: Any] = ["typ": "dpop+jwt", "alg": "ES256"]
        var payloadObj: [String: Any] = [
            "jti": UUID().uuidString,
            "htm": htm,
            "htu": String(htu.split(separator: "?", maxSplits: 1).first ?? ""),
            "iat": Int(Date().timeIntervalSince1970)
        ]
        if let tokenVinculado, !tokenVinculado.isEmpty {
            let digest = SHA256.hash(data: Data(tokenVinculado.utf8))
            payloadObj["ath"] = b64url(Data(digest))
        }
        let h = b64url(Self.serializarJsonSeguro(headerObj) ?? Data())
        let p = b64url(Self.serializarJsonSeguro(payloadObj) ?? Data())
        let entrada = "\(h).\(p)"
        // R1-2: o servidor recusa `s` alto no DPoP também (`verificar_com_chave`).
        let sig = AssinaturaP256.sBaixo((try? chave.signature(for: Data(entrada.utf8)).rawRepresentation) ?? Data())
        return "\(entrada).\(b64url(sig))"
    }

    /// M-05 / R1-MOB-04: logout revoga inscrição push e encerra aparelho enviando Bearer + DPoP (`ath`),
    /// e em seguida limpa todo estado sensível local (incluindo `avisos:ler` do App Group).
    private func sair() async {
        if let host = lerKeychain(conta: "host_base"),
           let bearer = lerKeychain(conta: "access_token") {
            if let pushId = lerKeychain(conta: "push_inscricao_id"),
               UrlGuardaIOS.validarPushInscricaoId(pushId),
               let urlPush = URL(string: "https://\(host)/api/v1/push/inscricoes/\(pushId)") {
                var reqPush = URLRequest(url: urlPush)
                reqPush.httpMethod = "DELETE"
                reqPush.setValue("Bearer \(bearer)", forHTTPHeaderField: "Authorization")
                reqPush.setValue(assinarProvaDpop(htm: "DELETE", htu: urlPush.absoluteString, tokenVinculado: bearer), forHTTPHeaderField: "DPoP")
                reqPush.setValue("1", forHTTPHeaderField: "X-Nucleo-Acao")
                reqPush.setValue(UUID().uuidString, forHTTPHeaderField: "Idempotency-Key")
                _ = try? await sessaoRede.data(for: reqPush)
            }
            if let urlSair = URL(string: "https://\(host)/api/v1/aparelhos/sair") {
                var reqSair = URLRequest(url: urlSair)
                reqSair.httpMethod = "POST"
                reqSair.setValue("Bearer \(bearer)", forHTTPHeaderField: "Authorization")
                reqSair.setValue(assinarProvaDpop(htm: "POST", htu: urlSair.absoluteString, tokenVinculado: bearer), forHTTPHeaderField: "DPoP")
                reqSair.setValue("1", forHTTPHeaderField: "X-Nucleo-Acao")
                _ = try? await sessaoRede.data(for: reqSair)
            }
        }
        limparEstadoSensivelLocal()
    }

    private func limparEstadoSensivelLocal() {
        let limparQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.servicoKeychain
        ]
        SecItemDelete(limparQuery as CFDictionary)

        // R1-MOB-12 / CM-37.2: apaga também o token restrito `avisos:ler` do Keychain compartilhado (App Group)
        let limparAvisosGrupo: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.servicoKeychainAvisos,
            kSecAttrAccessGroup as String: Self.accessGroupKeychain
        ]
        SecItemDelete(limparAvisosGrupo as CFDictionary)
        let limparAvisosLocal: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.servicoKeychainAvisos
        ]
        SecItemDelete(limparAvisosLocal as CFDictionary)

        let limparChaves: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: Data(Self.tagChaveNivel3.utf8)
        ]
        SecItemDelete(limparChaves as CFDictionary)
        if let cacheDir = try? Self.prepararDiretorioCacheProtegido() {
            try? FileManager.default.removeItem(at: cacheDir)
        }
        if let grupoUrl = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: Self.grupoApp) {
            try? FileManager.default.removeItem(at: grupoUrl.appendingPathComponent("share_pendente", isDirectory: true))
        }
        UNUserNotificationCenter.current().setBadgeCount(0) { _ in }
    }
}
