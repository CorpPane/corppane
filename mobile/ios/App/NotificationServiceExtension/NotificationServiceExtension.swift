import Foundation
import Security
import UserNotifications

/// Delegate efêmero que recusa redirecionamento automático na NSE (Sec-W1 / M-16).
private final class NseRedirecionamentoBloqueadoDelegate: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }
}

/// Notification Service Extension iOS (W-125 / M-16 / CM-24.1 / CM-37.2).
///
/// Recebe exclusivamente envelope APNs neutro `{ ref, cat, badge }` (zero dado de cliente,
/// CNPJ, telefone, texto ou commit trafegando pelos servidores da Apple) e busca os detalhes
/// em `GET /api/v1/avisos/{ref}` usando o token restrito `avisos:ler` mantido no Keychain do
/// App Group (`kSecAttrAccessGroup`) com `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`.
public final class NotificationServiceExtension: UNNotificationServiceExtension {
    public static let servicoKeychainAvisos = "com.orquestrador.mobile.avisos.v1"
    public static let accessGroupKeychain = "group.com.orquestrador.mobile"
    private static let contaTokenAvisos = "token_avisos_ler"
    private static let contaHostBase = "host_base"
    /// Nome do produto que a pessoa vê: cópia de `OrquestradorBridgePlugin.nomeProduto` (outro alvo; a suíte confere).
    private static let nomeProduto = "CorpPane"
    private static let textoNeutroPadrao = "Pendência nova no \(nomeProduto)"

    // CM-24.1: lista fechada de categorias de alerta push (inclui "entrega")
    public static let categoriasPermitidas: Set<String> = [
        "duvida", "permissao", "aviso", "entrega"
    ]
    private static let parametrosProibidos: Set<String> = [
        "token", "access_token", "bearer", "auth", "authorization", "key", "secret",
        "senha", "password", "ticket", "bilhete", "refresh_token", "id_token", "jwt",
        "api_key", "apikey", "codigo_pareamento", "device_token", "orq_at", "orq_rt",
        "session", "motor_sessao", "motor_web", "__host-motor_web"
    ]
    private static let reRefValida = try! NSRegularExpression(pattern: "^[A-Za-z0-9_-]{8,128}$")
    private static let reHostAscii = try! NSRegularExpression(pattern: "^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
    private static let reDeepLink = try! NSRegularExpression(pattern: "^\\/(?:conversas\\/nova|orq\\/(?:caixa|por-ti|conversas|equipe|agenda|subir)|mesa|caixa|por-ti|conversas)(?:\\/[A-Za-z0-9._-]{1,128})?$")
    private static let reDotSegment = try! NSRegularExpression(pattern: "(^|\\/)(?:\\.{1,2}|%2e(?:\\.|%2e)?|\\.%2e)(\\/|$)", options: [.caseInsensitive])

    private let sessao: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.httpShouldSetCookies = false
        config.httpCookieAcceptPolicy = .never
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        return URLSession(configuration: config, delegate: NseRedirecionamentoBloqueadoDelegate(), delegateQueue: nil)
    }()

    private var contentHandler: ((UNNotificationContent) -> Void)?
    private var bestAttemptContent: UNMutableNotificationContent?

    public override func didReceive(
        _ request: UNNotificationRequest,
        withContentHandler contentHandler: @escaping (UNNotificationContent) -> Void
    ) {
        self.contentHandler = contentHandler
        let copia = (request.content.mutableCopy() as? UNMutableNotificationContent) ?? UNMutableNotificationContent()
        self.bestAttemptContent = copia

        // M-16 / R1-MOB-12: garante fallback neutro fechado + categoria com hiddenPreviewsBodyPlaceholder
        copia.title = Self.nomeProduto
        copia.body = Self.textoNeutroPadrao
        copia.categoryIdentifier = "ORQ_PENDENCIA"

        let userInfo = request.content.userInfo
        guard let ref = userInfo["ref"] as? String,
              let cat = userInfo["cat"] as? String,
              Self.categoriasPermitidas.contains(cat),
              Self.validarRef(ref) else {
            contentHandler(copia)
            return
        }

        guard let tokenAvisos = Self.lerKeychainAfterFirstUnlock(conta: Self.contaTokenAvisos),
              let hostBase = Self.lerKeychainAfterFirstUnlock(conta: Self.contaHostBase),
              Self.casa(Self.reHostAscii, em: hostBase),
              let url = URL(string: "https://\(hostBase)/api/v1/avisos/\(ref)") else {
            contentHandler(copia)
            return
        }

        var req = URLRequest(url: url)
        req.httpMethod = "GET"
        req.timeoutInterval = 8
        req.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        req.setValue("Bearer \(tokenAvisos)", forHTTPHeaderField: "Authorization")
        req.setValue("application/json", forHTTPHeaderField: "Accept")

        let tarefa = sessao.dataTask(with: req) { data, response, error in
            defer { contentHandler(copia) }
            guard error == nil, let http = response as? HTTPURLResponse else { return }

            if http.statusCode == 401 {
                // M-06 / W-134: aparelho revogado — apaga token avisos:ler imediatamente e entrega neutro
                Self.apagarTokenAvisos()
                return
            }
            guard http.statusCode == 200,
                  let data,
                  let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                return
            }

            if let titulo = json["titulo"] as? String, !titulo.isEmpty {
                copia.title = String(titulo.prefix(120))
            }
            if let resumo = json["resumo"] as? String, !resumo.isEmpty {
                copia.body = String(resumo.prefix(240))
            }
            // W-92 / CM-18: valida rota_destino contra Open Redirect e parâmetros proibidos
            if let rotaBruta = json["rota_destino"] as? String,
               let rotaSegura = Self.validarRotaDestinoSegura(rotaBruta) {
                copia.userInfo["rota_destino"] = rotaSegura
            } else {
                copia.userInfo.removeValue(forKey: "rota_destino")
            }
        }
        tarefa.resume()
    }

    public override func serviceExtensionTimeWillExpire() {
        if let handler = contentHandler, let fallback = bestAttemptContent {
            handler(fallback)
        }
    }

    private static func casa(_ re: NSRegularExpression, em texto: String) -> Bool {
        let range = NSRange(texto.startIndex..<texto.endIndex, in: texto)
        return re.firstMatch(in: texto, options: [], range: range) != nil
    }

    private static func validarRef(_ ref: String) -> Bool {
        return casa(reRefValida, em: ref)
    }

    private static func contemParametroProibido(_ bruto: String) -> Bool {
        if bruto.isEmpty { return false }
        for par in bruto.split(separator: "&") {
            let chave = String(par.split(separator: "=", maxSplits: 1).first ?? "")
            let semMais = chave.replacingOccurrences(of: "+", with: " ")
            let decodificada = (semMais.removingPercentEncoding ?? semMais)
                .trimmingCharacters(in: .whitespacesAndNewlines)
                .lowercased()
            if parametrosProibidos.contains(decodificada) {
                return true
            }
        }
        return false
    }

    /// W-92 / CM-18: garante que rota_destino vinda da API seja sempre um caminho interno autorizado.
    public static func validarRotaDestinoSegura(_ rota: String) -> String? {
        if rota.isEmpty || rota.count > 1024 { return nil }
        for scalar in rota.unicodeScalars {
            if scalar.value <= 0x20 || scalar.value == 0x7F || scalar == "\\" {
                return nil
            }
        }
        if rota.contains("://") || rota.contains("@") || rota.lowercased().contains("%5c") {
            return nil
        }
        let partesHash = rota.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false)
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
        return rota
    }

    /// W-125 / CM-37.2: grava/lê exclusivamente o token restrito `avisos:ler` no Keychain do
    /// App Group (`kSecAttrAccessGroup`) com `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`.
    public static func gravarTokenAvisos(_ token: String, hostBase: String) {
        for (conta, valor) in [(contaTokenAvisos, token), (contaHostBase, hostBase)] {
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

    private static func lerKeychainAfterFirstUnlock(conta: String) -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: servicoKeychainAvisos,
            kSecAttrAccessGroup as String: accessGroupKeychain,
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

    public static func apagarTokenAvisos() {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: servicoKeychainAvisos,
            kSecAttrAccessGroup as String: accessGroupKeychain
        ]
        SecItemDelete(query as CFDictionary)
    }
}
