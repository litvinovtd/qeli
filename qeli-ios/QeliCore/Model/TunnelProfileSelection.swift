import Foundation

/// Explicit launches are authoritative, including invalid/stale requests. Only an
/// absent one-shot request may use the profile persisted for automatic launches.
enum TunnelProfileSelection {
    static let bindingKey = "profileSelection"
    static let localBinding = "local"
    static let managedBinding = "managed"

    static func resolve(
        requested: Any?,
        configured: Any?,
        binding: Any? = nil,
        archiveActiveProfile: UUID? = nil
    ) -> UUID? {
        guard let text = (requested ?? configured) as? String,
              let id = UUID(uuidString: text) else { return nil }
        guard requested == nil, let binding else { return id }
        guard let binding = binding as? String else { return nil }
        switch binding {
        case localBinding:
            // A profile selection and its system routing policy are stored separately.
            // If the app has published a new selection, refuse to start the old tunnel
            // while its corresponding NetworkExtension preferences are being replaced.
            return id == archiveActiveProfile ? id : nil
        case managedBinding:
            return id
        default:
            return nil
        }
    }
}
