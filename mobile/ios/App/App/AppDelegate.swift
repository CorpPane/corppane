@preconcurrency import Capacitor
import UIKit

/// AppDelegate da casca iOS do Novo Núcleo Orquestrador (Sec-W6 / R1-MOB-15 / R2-9).
///
/// - Recebe exclusivamente Universal Links HTTPS verificados via `application(_:continue:restorationHandler:)`
///   encaminhando para `OrquestradorBridgeViewController.receberUniversalLink(_:)`.
/// - Recusa explicitamente `application(_:open:options:)` (zero esquema próprio de deep link/pareamento).
@main
@MainActor
public final class AppDelegate: UIResponder, UIApplicationDelegate {
    public var window: UIWindow?

    public func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil
    ) -> Bool {
        let janela = UIWindow(frame: UIScreen.main.bounds)
        janela.rootViewController = OrquestradorBridgeViewController()
        janela.makeKeyAndVisible()
        self.window = janela
        return true
    }

    /// Sec-W6 / CM-43.1: proíbe abertura por esquema próprio (`CFBundleURLTypes` ausente + recusa explícita).
    public func application(
        _ app: UIApplication,
        open url: URL,
        options: [UIApplication.OpenURLOptionsKey: Any] = [:]
    ) -> Bool {
        return false
    }

    /// Sec-W6 / R1-MOB-15: roteia Universal Links HTTPS verificados (incluindo `/conversas/nova#rascunho=<id>`
    /// e `/orq/por-ti?tipo=duvida&id=...`) através da validação estrutural `UrlGuardaIOS`.
    public func application(
        _ application: UIApplication,
        continue userActivity: NSUserActivity,
        restorationHandler: @escaping ([UIUserActivityRestoring]?) -> Void
    ) -> Bool {
        guard let vc = window?.rootViewController as? OrquestradorBridgeViewController else {
            return false
        }
        return vc.receberUniversalLink(userActivity)
    }
}
