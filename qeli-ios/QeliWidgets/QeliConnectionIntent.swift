import AppIntents
import Foundation
import WidgetKit

private struct QeliWidgetIntentError: LocalizedError {
    let errorDescription: String?

    init(_ key: String) {
        let language = SettingsStore().load().language.rawValue
        let bundle = Bundle.main.path(forResource: language, ofType: "lproj").flatMap(Bundle.init(path:))
        errorDescription = (bundle ?? .main).localizedString(forKey: key, value: nil, table: nil)
    }
}

struct QeliToggleConnectionIntent: AppIntent {
    static var title: LocalizedStringResource = "Set Qeli VPN Connection"
    static var description = IntentDescription("Connect or disconnect the active Qeli profile.")
    static var openAppWhenRun = true
    static var isDiscoverable = false
    static var authenticationPolicy: IntentAuthenticationPolicy = .requiresAuthentication

    // An older cached widget supplied no value. Refuse that ambiguous toggle.
    @Parameter(title: "Connected")
    var connect: Bool?

    init() {}
    init(connect: Bool) { self.connect = connect }

    func perform() async throws -> some IntentResult {
        try await applyConnection(connect)
        return .result()
    }
}

@available(iOS 18.0, *)
struct QeliSetConnectionIntent: SetValueIntent {
    static var title: LocalizedStringResource = "Set Qeli VPN Connection"
    static var description = IntentDescription("Connect or disconnect the active Qeli profile.")
    static var openAppWhenRun = true
    static var isDiscoverable = false
    static var authenticationPolicy: IntentAuthenticationPolicy = .requiresAuthentication

    @Parameter(title: "Connected")
    var value: Bool

    func perform() async throws -> some IntentResult {
        try await applyConnection(value)
        return .result()
    }
}

@MainActor
private func applyConnection(_ connect: Bool?) async throws {
    defer {
        WidgetCenter.shared.reloadTimelines(ofKind: AppConstants.statusWidgetKind)
        if #available(iOS 18.0, *) {
            ControlCenter.shared.reloadControls(ofKind: AppConstants.connectionControlKind)
        }
    }
    guard WidgetControlBridge.widgetControlsEnabled else {
        throw QeliWidgetIntentError("Your organization disabled Qeli widget controls.")
    }
    guard let connect else {
        throw QeliWidgetIntentError("The Qeli widget was out of date. Tap again after it refreshes.")
    }
    #if QELI_CONTAINER_APP
    // WidgetKit runs this foreground intent in the app, where NetworkExtension is entitled.
    do { try await AppModel.shared.performWidgetConnection(connect: connect) }
    catch is CancellationError { throw QeliWidgetIntentError("The VPN action was superseded or cancelled.") }
    catch { throw QeliWidgetIntentError(error.localizedDescription) }
    #else
    // An extension process can neither apply nor confirm the NetworkExtension transaction.
    throw QeliWidgetIntentError("Open Qeli to control the VPN.")
    #endif
}
