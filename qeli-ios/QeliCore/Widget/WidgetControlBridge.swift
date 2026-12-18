import Foundation

enum WidgetControlBridge {
    static let urlScheme = "qeli-control"
    static let statusURL = URL(string: "qeli-control://status")!

    private static let controlsEnabledKey = "widget.control.enabled.v1"

    static func isControlURL(_ url: URL) -> Bool {
        url.scheme?.lowercased() == urlScheme && url.host?.lowercased() == "status"
    }

    static var widgetControlsEnabled: Bool {
        // Read a current managed policy first. The mirror also covers extensions
        // that have not yet received the managed settings dictionary.
        if let managed = ManagedConfigurationReader().load().widgetControlsEnabled {
            return managed
        }
        guard let defaults = UserDefaults(suiteName: AppConstants.appGroupIdentifier),
              defaults.object(forKey: controlsEnabledKey) != nil else { return true }
        return defaults.bool(forKey: controlsEnabledKey)
    }

    static func setWidgetControlsEnabled(_ enabled: Bool) {
        guard let defaults = UserDefaults(suiteName: AppConstants.appGroupIdentifier) else { return }
        defaults.set(enabled, forKey: controlsEnabledKey)
        // The app now waits for actions directly. Do not replay requests left by a previous build.
        defaults.removeObject(forKey: "widget.control.requests.v1")
    }
}
