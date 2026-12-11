import SwiftUI

struct ProfileEditorView: View {
    private static let roamingPolicies = ["auto", "required", "off"]
    @EnvironmentObject private var model: AppModel
    @Environment(\.dismiss) private var dismiss
    let profile: Profile?
    @State private var name: String
    @State private var configText: String
    @State private var roamingPolicy: String
    @State private var peerDirect = false
    @State private var peerDirectIdle = false
    @State private var peerFieldsReady = false
    @State private var validationError: String?
    @State private var showingReconnectNotice = false
    @State private var initializedDefaultName = false

    init(profile: Profile?) {
        self.profile = profile
        let initialText = profile?.configText ?? Profile.template.configText
        let initialRoaming = (try? VPNConfig(parsing: initialText))?.roamingPolicy ?? "auto"
        _name = State(initialValue: profile?.name ?? "")
        _configText = State(initialValue: initialText)
        _roamingPolicy = State(initialValue: initialRoaming)
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("Profile name") { TextField("Profile name", text: $name) }
                Section {
                    Picker("Session roaming", selection: $roamingPolicy) {
                        ForEach(Self.roamingPolicies, id: \.self) { policy in
                            Text(LocalizedStringKey(
                                policy == "auto" ? "Automatic (when supported)"
                                : policy == "required" ? "Required" : "Disabled"
                            )).tag(policy)
                        }
                    }
                } footer: {
                    Text("Auto keeps the authenticated session across network changes when supported, otherwise reconnects. Required refuses unsupported servers or platforms.")
                }
                if ConfigCore.supportsField("peer_direct") {
                    Section {
                        Toggle("Allow direct peer connections", isOn: Binding(
                            get: { peerDirect }, set: { updatePeerFlag("peer_direct", enabled: $0) }
                        ))
                        if ConfigCore.supportsField("peer_direct_idle") {
                            Toggle("Keep direct connections while idle", isOn: Binding(
                                get: { peerDirectIdle }, set: { updatePeerFlag("peer_direct_idle", enabled: $0) }
                            ))
                            .disabled(!peerDirect)
                        }
                    } footer: {
                        if ConfigCore.supportsField("peer_direct_idle") {
                            Text("Enable idle renewal on both clients.")
                        }
                    }
                    .disabled(!peerFieldsReady)
                }
                Section("Config (INI)") {
                    TextEditor(text: $configText)
                        .font(.system(.body, design: .monospaced))
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .frame(minHeight: 320)
                }
                if let validationError {
                    Section { Label(validationError, systemImage: "exclamationmark.triangle.fill").foregroundStyle(QeliTheme.error) }
                }
            }
            .navigationTitle(profile == nil ? LocalizedStringKey("New profile") : LocalizedStringKey("Edit profile"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") {
                        do {
                            var editedConfig = try VPNConfig(parsing: configText)
                            editedConfig.roamingPolicy = roamingPolicy
                            let normalized = try editedConfig.toINI()
                            let reconnectRequired = try model.saveProfile(
                                original: profile, name: name, configText: normalized
                            )
                            if reconnectRequired { showingReconnectNotice = true }
                            else { dismiss() }
                        } catch { validationError = model.localized(error.localizedDescription) }
                    }
                }
            }
        }
        .task(id: configText) {
            guard ConfigCore.supportsField("peer_direct") else { return }
            do { try await Task.sleep(nanoseconds: 180_000_000) } catch { return }
            syncPeerFlags()
        }
        .onAppear {
            guard !initializedDefaultName else { return }
            initializedDefaultName = true
            if profile == nil && name.isEmpty { name = model.localized("My server") }
        }
        .alert("Reconnect required", isPresented: $showingReconnectNotice) {
            Button("OK") { dismiss() }
        } message: {
            Text("The active profile was saved. Disconnect and connect again to apply it to the running tunnel.")
        }
    }

    private func syncPeerFlags() {
        let values = try? ConfigCore.readProfileValues(configText)
        peerFieldsReady = values != nil
        peerDirect = values?["peer_direct"] as? Bool ?? false
        peerDirectIdle = values?["peer_direct_idle"] as? Bool ?? false
    }

    private func updatePeerFlag(_ key: String, enabled: Bool) {
        do {
            configText = try ConfigCore.patchProfileFlag(configText, key: key, enabled: enabled)
            syncPeerFlags()
        } catch { validationError = model.localized(error.localizedDescription) }
    }
}
