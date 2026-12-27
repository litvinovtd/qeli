import Combine
import Foundation
import Network
import NetworkExtension
import SwiftUI
import WidgetKit

enum ReachabilityState: Equatable {
    case idle
    case checking
    case reachable(milliseconds: Int)
    /// Provider state is known, but no valid in-tunnel RTT was measured.
    case connectedWithoutRTT
    case unavailable(String)

    static func activeTunnel(_ phase: TunnelPhase) -> Self {
        phase == .connected ? .connectedWithoutRTT : .idle
    }
}

struct AppAlert: Identifiable {
    let id = UUID()
    /// English localization key; the view resolves it via `LocalizedStringKey`.
    var title: String
    var message: String
    /// Set when `message` is already-interpolated display text (a version number, a server
    /// error) rather than a key, so the view shows it as-is instead of looking it up.
    var isLiteralMessage = false
}

enum ConnectionCommandError: LocalizedError {
    case noProfile
    case unconfiguredProfile
    case invalidSigning
    case controlsDisabled
    case managedOnDemand
    case timedOut
    case onDemandWaiting
    case tunnelFailed(String)

    var errorDescription: String? {
        switch self {
        case .noProfile: return "Create or import a profile first."
        case .unconfiguredProfile:
            return "Replace SERVER_IP_OR_HOST and the placeholder credentials with your Qeli server settings."
        case .invalidSigning: return "This copy of Qeli is missing the required VPN entitlements."
        case .controlsDisabled: return "Your organization disabled Qeli widget controls."
        case .managedOnDemand: return "Your organization requires VPN On Demand."
        case .timedOut: return "Qeli could not confirm the requested VPN state in time."
        case .onDemandWaiting: return "Connect On Demand is waiting for the current network policy."
        case .tunnelFailed(let message): return message.isEmpty ? "Could not start the VPN tunnel" : message
        }
    }
}

@MainActor
final class AppModel: ObservableObject {
    static let shared = AppModel()

    @Published private(set) var profiles: [Profile] = []
    @Published private(set) var activeProfileID: UUID? {
        didSet {
            if oldValue != activeProfileID {
                probeRevision &+= 1
                reachability.removeAll()
            }
        }
    }
    @Published var settings: AppSettings
    @Published private(set) var tunnelSnapshot: TunnelSnapshot
    @Published private(set) var reachability: [UUID: ReachabilityState] = [:]
    @Published private(set) var logLines: [TunnelLogLine] = []
    @Published private(set) var updateCheckState: UpdateCheckState = .idle
    @Published private(set) var managedConfiguration: QeliManagedConfiguration
    @Published var alert: AppAlert?
    @Published var pendingDeepLink: URL?

    let tunnelManager: TunnelManager
    private let profileStore: ProfileStore
    private let settingsStore: SettingsStore
    private let sharedTunnelStore: SharedTunnelStore
    private var archive: ProfileArchive
    private var cancellables = Set<AnyCancellable>()
    private var automaticUpdateChecked = false
    private var updateTask: Task<Void, Never>?
    private var updateTaskIsAutomatic = false
    private var updateCheckGeneration: UInt64 = 0
    private var updateTeardownsInProgress = 0
    private struct ProbeRequest {
        let profile: Profile
        let automatic: Bool
    }
    private var queuedProbes: [ProbeRequest] = []
    private var activeProbeTasks: [UUID: Task<Void, Never>] = [:]
    private var automaticProbeIDs = Set<UUID>()
    private var automaticProbeTask: Task<Void, Never>?
    private var isForeground = false
    private var tunnelStatePrepared = false
    private var lastProbeSweep: TimeInterval?
    private var probeRevision: UInt64 = 0
    private var queuedOrActiveProbeIDs = Set<UUID>()
    private var startupSigningInvalid = false
    private var profileStoreLoadRejected = false
    private var activeProbeCount = 0
    private let managedPolicyGate = PreferenceMutationGate()
    private let connectionCommands = ConnectionCommandSequence()
    private static let maximumConcurrentProbes = 4

    init(
        profileStore: ProfileStore = ProfileStore(),
        settingsStore: SettingsStore = SettingsStore(),
        sharedTunnelStore: SharedTunnelStore = SharedTunnelStore()
    ) {
        let managedConfiguration = ManagedConfigurationReader().load()
        self.profileStore = profileStore
        self.settingsStore = settingsStore
        self.sharedTunnelStore = sharedTunnelStore
        self.settings = settingsStore.load()
        self.managedConfiguration = managedConfiguration
        self.tunnelManager = TunnelManager(sharedStore: sharedTunnelStore)
        self.tunnelSnapshot = sharedTunnelStore.snapshot()
        self.logLines = sharedTunnelStore.logLines()
        let missingSigningRequirements = IOSSigningDiagnostics.missingRequirements()
        if !missingSigningRequirements.isEmpty {
            self.archive = .initial
            self.startupSigningInvalid = true
            self.profileStoreLoadRejected = true
            self.alert = Self.invalidSigningAlert
        } else {
            do {
                self.archive = try profileStore.load(initializeIfMissing: true)
            } catch {
                self.archive = .initial
                self.profileStoreLoadRejected = true
                if (error as? KeychainError)?.isMissingEntitlement == true {
                    self.startupSigningInvalid = true
                    self.alert = Self.invalidSigningAlert
                } else {
                    self.alert = AppAlert(title: "Profile store error", message: error.localizedDescription,
                                          isLiteralMessage: true)
                }
            }
        }
        profiles = archive.profiles
        if managedConfiguration.hasActiveProfilePolicy {
            activeProfileID = managedConfiguration.activeProfileID.flatMap { managedID in
                archive.profiles.contains(where: { $0.id == managedID }) ? managedID : nil
            }
        } else {
            activeProfileID = archive.activeProfileID
        }
        do {
            try sharedTunnelStore.setRetainLastErrorReport(settings.retainLastErrorReport)
        } catch {
            if settings.retainLastErrorReport {
                settings.retainLastErrorReport = false
                settingsStore.save(settings)
            }
            if alert == nil {
                alert = AppAlert(title: "Could not update diagnostic retention",
                                 message: localized(error.localizedDescription), isLiteralMessage: true)
            }
        }
        WidgetControlBridge.setWidgetControlsEnabled(
            managedConfiguration.widgetControlsEnabled ?? true
        )

        tunnelManager.$snapshot
            .receive(on: RunLoop.main)
            .sink { [weak self] value in
                guard let self else { return }
                let previousPhase = tunnelSnapshot.phase
                if previousPhase != value.phase || tunnelSnapshot.connectedAt != value.connectedAt
                    || tunnelSnapshot.tunnelGateway != value.tunnelGateway
                    || tunnelSnapshot.profileID != value.profileID {
                    probeRevision &+= 1
                    reachability.removeAll()
                    if let id = value.displayedProfileID(selected: activeProfileID), value.phase == .connected {
                        reachability[id] = .connectedWithoutRTT
                    }
                }
                tunnelSnapshot = value
                logLines = sharedTunnelStore.logLines()
                if previousPhase != value.phase {
                    configureAutomaticProbes(runImmediately: true)
                    WidgetCenter.shared.reloadTimelines(ofKind: AppConstants.statusWidgetKind)
                    if #available(iOS 18.0, *) {
                        ControlCenter.shared.reloadControls(ofKind: AppConstants.connectionControlKind)
                    }
                }
                if !hasPrivateUpdatePath,
                   (updateTask != nil || updateCheckState == .checking) {
                    // Unexpected provider loss cannot be awaited here, but cancellation is
                    // still delivered immediately. Code-driven stops use the awaited barrier
                    // in cancelUpdateCheckBeforeTunnelTeardown() below.
                    _ = cancelUpdateCheck(resetAutomatic: true)
                }
                maybeCheckForUpdates()
            }
            .store(in: &cancellables)

        // A provider can remain alive in a fail-closed error state. Conversely, its final
        // system disconnect may preserve the same visible error phase. Observe both axes.
        tunnelManager.$systemStatus
            .removeDuplicates()
            .receive(on: RunLoop.main)
            .sink { [weak self] _ in self?.configureAutomaticProbes(runImmediately: true) }
            .store(in: &cancellables)

        Task { [weak self] in
            guard let self else { return }
            guard !startupSigningInvalid else { return }
            do {
                try await tunnelManager.prepare()
                tunnelSnapshot = tunnelManager.snapshot
                tunnelStatePrepared = true
                await refreshManagedConfiguration(forceVPNPolicy: true)
                if !connectionCommands.hasStarted,
                   settings.autoConnectOnLaunch, !tunnelSnapshot.phase.isActive, activeProfile != nil {
                    let command = connectionCommands.begin()
                    try await connectSelectedProfile(command)
                } else if !connectionCommands.hasStarted, !managedConfiguration.hasActiveProfilePolicy,
                          managedConfiguration.onDemandEnabled == nil, effectiveOnDemandEnabled {
                    // Align existing system preferences with the current local selection after upgrade.
                    let revision = tunnelManager.reserveOnDemandUpdate()
                    try await updateOnDemand(settings: effectiveSettings, revision: revision)
                }
                configureAutomaticProbes(runImmediately: true)
            } catch is CancellationError {
                configureAutomaticProbes(runImmediately: false)
                return
            } catch {
                // A failed launch auto-connect must not disable polling forever after
                // the system VPN status itself was successfully reconciled.
                configureAutomaticProbes(runImmediately: true)
                present(error, title: "VPN configuration")
            }
        }
    }

    private static var invalidSigningAlert: AppAlert {
        AppAlert(
            title: "Invalid iOS signing",
            message: "This copy of Qeli is missing the Apple VPN, App Group or Keychain entitlements. Install a correctly signed build from TestFlight, the App Store, or an authorized Apple Developer team."
        )
    }

    var activeProfile: Profile? {
        profiles.first(where: { $0.id == activeProfileID })
    }

    var isTunnelBusy: Bool { tunnelSnapshot.phase.isActive }
    var displayedProfile: Profile? {
        let id = tunnelSnapshot.displayedProfileID(selected: activeProfileID)
        return profiles.first { $0.id == id }
    }

    private var profileInUse: Bool {
        isTunnelBusy || tunnelManager.isStartingConnection || !vpnIsStopped
    }

    var canSwitchProfile: Bool {
        !profileInUse && !managedConfiguration.hasActiveProfilePolicy
    }
    var effectiveOnDemandEnabled: Bool {
        managedConfiguration.onDemandEnabled ?? settings.onDemandEnabled
    }

    private var effectiveSettings: AppSettings {
        var value = settings
        value.onDemandEnabled = effectiveOnDemandEnabled
        // An explicit managed "On Demand = enabled" remains authoritative. Outside MDM,
        // manual Disconnect clears the device-local desired bit and cancels auto-resume.
        if managedConfiguration.onDemandEnabled == true { value.connectionDesired = true }
        return value
    }

    func toggleConnection() async {
        let connect = !isTunnelBusy
        let command = connectionCommands.begin()
        do {
            if connect { try await connectSelectedProfile(command) }
            else { try await disconnectManually(command) }
        } catch is CancellationError {
            return
        } catch {
            present(error, title: connect ? "Could not connect" : "VPN settings")
        }
    }

    private func connectSelectedProfile(_ command: UInt64) async throws {
        try connectionCommands.check(command)
        try await tunnelManager.prepare()
        try connectionCommands.check(command)
        if tunnelManager.currentSystemStatus == .disconnecting || tunnelManager.isStartingConnection {
            try await waitForConnectionCommand(command) {
                self.tunnelManager.currentSystemStatus != .disconnecting && !self.tunnelManager.isStartingConnection
            }
        }
        try connectionCommands.check(command)
        guard !profileStoreLoadRejected, let activeProfile else { throw ConnectionCommandError.noProfile }
        let config = try VPNConfig(parsing: activeProfile.configText)
        guard config.serverAddress != "SERVER_IP_OR_HOST" else {
            throw ConnectionCommandError.unconfiguredProfile
        }

        if !vpnIsStopped || tunnelManager.snapshot.phase == .waiting {
            let previousDesired = settings.connectionDesired
            setConnectionDesired(true)
            let revision = tunnelManager.reserveOnDemandUpdate()
            do {
                try await updateOnDemand(settings: effectiveSettings, revision: revision)
            } catch {
                restoreConnectionIntent(previousDesired, command: command, after: error)
                throw error
            }
            return
        }

        automaticProbeTask?.cancel()
        automaticProbeTask = nil
        cancelAutomaticProbes()
        defer { configureAutomaticProbes(runImmediately: false) }
        var requestedSettings = effectiveSettings
        requestedSettings.connectionDesired = true
        try await tunnelManager.connect(
            profile: activeProfile, settings: requestedSettings,
            managedProfile: managedConfiguration.hasActiveProfilePolicy,
            preferencesSaved: {
                if self.connectionCommands.isCurrent(command) {
                    self.setConnectionDesired(true)
                }
            },
            checkIntent: {
                try self.connectionCommands.check(command)
                guard self.activeProfile?.id == activeProfile.id,
                      self.activeProfile?.configText == activeProfile.configText else { throw CancellationError() }
            })
    }

    func performWidgetConnection(connect: Bool) async throws {
        guard !startupSigningInvalid else { throw ConnectionCommandError.invalidSigning }
        let command = connectionCommands.begin()
        await refreshManagedConfiguration()
        try connectionCommands.check(command)
        guard managedConfiguration.widgetControlsEnabled != false,
              WidgetControlBridge.widgetControlsEnabled else { throw ConnectionCommandError.controlsDisabled }
        if connect {
            try await connectSelectedProfile(command)
        } else {
            try await disconnectManually(command)
        }
        let requestedProfileID = activeProfileID
        try await waitForConnectionCommand(command) {
            if !connect { return self.vpnIsStopped && !self.tunnelManager.isStartingConnection }
            guard self.activeProfileID == requestedProfileID else { throw CancellationError() }
            let snapshot = self.tunnelManager.snapshot
            if snapshot.phase == .error {
                throw ConnectionCommandError.tunnelFailed(snapshot.error ?? snapshot.message)
            }
            if self.vpnIsStopped && snapshot.phase == .waiting {
                throw ConnectionCommandError.onDemandWaiting
            }
            return snapshot.confirmsWidgetConnection(
                systemConnected: self.tunnelManager.currentSystemStatus == .connected,
                requestedProfileID: requestedProfileID)
        }
    }

    private var vpnIsStopped: Bool {
        let status = tunnelManager.currentSystemStatus
        return status == .invalid || status == .disconnected
    }

    private func waitForConnectionCommand(_ command: UInt64, completed: @MainActor () throws -> Bool) async throws {
        guard try await connectionCommands.waitUntil(command, timeout: .seconds(20), completed: completed) else {
            throw ConnectionCommandError.timedOut
        }
    }

    func selectProfile(_ id: UUID) {
        guard canSwitchProfile else {
            if managedConfiguration.hasActiveProfilePolicy {
                alert = AppAlert(
                    title: "Managed profile",
                    message: "Your organization controls the active VPN profile."
                )
            } else {
                alert = AppAlert(title: "Tunnel active", message: "Disconnect before switching profile.")
            }
            return
        }
        let previous = archive
        archive.activeProfileID = id
        persistArchive(rollbackTo: previous)
    }

    /// Returns whether a running tunnel still uses the previous active configuration.
    @discardableResult
    func saveProfile(original: Profile?, name: String, configText: String) throws -> Bool {
        let previous = archive
        let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedName.isEmpty else { throw VPNConfigError.invalid("profile name is empty") }
        let config = try VPNConfig(parsing: configText)
        let normalized = try config.toINI(label: trimmedName)
        var reconnectRequired = false
        if let original {
            guard let index = archive.profiles.firstIndex(where: { $0.id == original.id }),
                  archive.profiles[index] == original else {
                throw ProfileStoreError.staleProfile
            }
            reconnectRequired = (
                profileInUse && (original.id == activeProfileID || original.id == tunnelSnapshot.profileID) &&
                archive.profiles[index].configText != normalized
            )
            archive.profiles[index].name = trimmedName
            archive.profiles[index].configText = normalized
            archive.profiles[index].modifiedAt = Date()
        } else {
            let profile = Profile(name: trimmedName, configText: normalized)
            archive.profiles.append(profile)
            if canSwitchProfile { archive.activeProfileID = profile.id }
        }
        do { try commitArchive() }
        catch { archive = previous; throw error }
        return reconnectRequired
    }

    @discardableResult
    func importProfile(_ rawText: String, suggestedName: String? = nil) throws -> Profile {
        let previous = archive
        let profile = try ProfileImportPolicy.profile(rawText: rawText, suggestedName: suggestedName)
        archive.profiles.append(profile)
        if canSwitchProfile { archive.activeProfileID = profile.id }
        do { try commitArchive() }
        catch { archive = previous; throw error }
        return profile
    }

    func importDeepLink() {
        guard let url = pendingDeepLink else { return }
        pendingDeepLink = nil
        do { _ = try importProfile(url.absoluteString) }
        catch { present(error, title: "Invalid qeli:// link") }
    }

    func duplicate(_ id: UUID) {
        guard let index = archive.profiles.firstIndex(where: { $0.id == id }) else { return }
        let previous = archive
        let source = archive.profiles[index]
        let copy = Profile(name: String(format: localized("%@ (copy)"), source.name), configText: source.configText)
        archive.profiles.insert(copy, at: index + 1)
        do { try commitArchive() }
        catch {
            archive = previous
            present(error, title: "Could not duplicate profile")
        }
    }

    func delete(_ original: Profile) {
        guard let index = archive.profiles.firstIndex(where: { $0.id == original.id }),
              archive.profiles[index] == original else {
            alert = AppAlert(
                title: "Profile changed",
                message: "Profile changed while the dialog was open. Reopen it before deleting."
            )
            return
        }
        if original.id == managedConfiguration.activeProfileID {
            alert = AppAlert(
                title: "Managed profile",
                message: "Remove the managed profile policy before deleting this profile."
            )
            return
        }
        if profileInUse && (original.id == activeProfileID || original.id == tunnelSnapshot.profileID) {
            alert = AppAlert(title: "Tunnel active", message: "Disconnect before deleting the active profile.")
            return
        }
        let previous = archive
        archive.profiles.remove(at: index)
        archive.normalize()
        persistArchive(rollbackTo: previous)
    }

    func move(fromOffsets: IndexSet, toOffset: Int) {
        let previous = archive
        archive.profiles.move(fromOffsets: fromOffsets, toOffset: toOffset)
        persistArchive(rollbackTo: previous)
    }

    func move(_ id: UUID, by offset: Int) {
        guard abs(offset) == 1,
              let source = archive.profiles.firstIndex(where: { $0.id == id }) else { return }
        let destination = source + offset
        guard archive.profiles.indices.contains(destination) else { return }
        let previous = archive
        archive.profiles.swapAt(source, destination)
        persistArchive(rollbackTo: previous)
    }

    func updateSettings(_ update: (inout AppSettings) -> Void) {
        let previousEffectiveSettings = effectiveSettings
        let previous = settings
        update(&settings)
        settings.trustedWiFiSSIDs = TrustedWiFiPolicy.normalized(settings.trustedWiFiSSIDs)
        settings.probeIntervalSeconds = ProfileAutoProbePolicy.clampIntervalSeconds(settings.probeIntervalSeconds)
        if previous.retainLastErrorReport != settings.retainLastErrorReport {
            // Persist revocation before attempting removal, so an I/O failure cannot keep
            // authorizing new reports. Enabling must initialize the journal successfully.
            if !settings.retainLastErrorReport { settingsStore.save(settings) }
            do { try sharedTunnelStore.setRetainLastErrorReport(settings.retainLastErrorReport) }
            catch {
                if settings.retainLastErrorReport { settings.retainLastErrorReport = false }
                present(error, title: "Could not update diagnostic retention")
            }
        }
        settingsStore.save(settings)
        if previous.autoProbeProfiles != settings.autoProbeProfiles
            || previous.probeIntervalSeconds != settings.probeIntervalSeconds {
            configureAutomaticProbes(runImmediately: true)
        }
        let current = settings
        let currentEffectiveSettings = effectiveSettings
        let onDemandPolicyChanged = Self.onDemandPolicyChanged(
            previousEffectiveSettings,
            currentEffectiveSettings
        )
        // Reserve while still in the synchronous UI mutation. Two rapidly-created Tasks
        // are not guaranteed to begin in creation order; the revision makes the latest
        // settings event authoritative even if an older Task reaches NetworkExtension last.
        let onDemandRevision = onDemandPolicyChanged
            ? tunnelManager.reserveOnDemandUpdate()
            : nil
        if current.checkForUpdates {
            maybeCheckForUpdates()
        } else {
            // Turning the opt-in off revokes an in-flight automatic or manual request too.
            _ = cancelUpdateCheck(resetAutomatic: true)
        }
        Task {
            if let onDemandRevision {
                do {
                    try await updateOnDemand(settings: currentEffectiveSettings, revision: onDemandRevision)
                } catch is CancellationError {
                    // A newer UI edit reserved the authoritative revision.
                } catch {
                    present(error, title: "VPN settings")
                }
            }
            do {
                if previous.allowLAN != current.allowLAN,
                   tunnelManager.systemStatus == .connected {
                    try await tunnelManager.reloadProviderSettings()
                }
            } catch is CancellationError {
            } catch {
                present(error, title: "VPN settings")
            }
        }
    }

    private static func onDemandPolicyChanged(_ previous: AppSettings, _ current: AppSettings) -> Bool {
        previous.onDemandEnabled != current.onDemandEnabled
            || previous.connectionDesired != current.connectionDesired
            || previous.trustedWiFiEnabled != current.trustedWiFiEnabled
            || previous.trustedWiFiSSIDs != current.trustedWiFiSSIDs
    }

    private func setConnectionDesired(_ desired: Bool) {
        guard settings.connectionDesired != desired else { return }
        settings.connectionDesired = desired
        settingsStore.save(settings)
    }

    private func updateOnDemand(settings: AppSettings, revision: UInt64) async throws {
        try await tunnelManager.updateOnDemand(
            settings: settings, profile: profileStoreLoadRejected ? nil : activeProfile,
            managedProfile: managedConfiguration.hasActiveProfilePolicy, revision: revision)
    }

    private func restoreConnectionIntent(_ previous: Bool, command: UInt64, after error: Error) {
        guard connectionCommands.isCurrent(command),
              !(error is CancellationError), !(error is OnDemandPreferencesReloadError) else { return }
        setConnectionDesired(previous)
    }

    /// Disarm automatic reconnect, drain the private update request, then recheck intent.
    private func disconnectManually(_ command: UInt64) async throws {
        try connectionCommands.check(command)
        guard managedConfiguration.onDemandEnabled != true else { throw ConnectionCommandError.managedOnDemand }
        let previousDesired = settings.connectionDesired
        setConnectionDesired(false)
        while true {
            try connectionCommands.check(command)
            guard !effectiveSettings.connectionDesired else { throw CancellationError() }
            let revision = tunnelManager.reserveOnDemandUpdate()
            do {
                try await updateOnDemand(settings: effectiveSettings, revision: revision)
            } catch is CancellationError {
                try connectionCommands.check(command)
                // A concurrent settings edit can supersede the rule write without superseding
                // the disconnect. Retry against its latest policy while the intent is current.
                continue
            } catch {
                restoreConnectionIntent(previousDesired, command: command, after: error)
                throw error
            }

            updateTeardownsInProgress += 1
            defer { updateTeardownsInProgress -= 1 }
            try await connectionCommands.stop(command, prepare: {
                await self.cancelUpdateCheckBeforeTunnelTeardown()
            }, stopTunnel: {
                if !self.effectiveSettings.connectionDesired {
                    self.tunnelManager.disconnect()
                }
            })
            guard !effectiveSettings.connectionDesired else { throw CancellationError() }
            return
        }
    }

    func setSceneActive(_ active: Bool) {
        guard isForeground != active else { return }
        isForeground = active
        configureAutomaticProbes(runImmediately: active)
    }

    private var systemTunnelDisconnected: Bool {
        tunnelManager.systemStatus == .disconnected || tunnelManager.systemStatus == .invalid
    }

    private func configureAutomaticProbes(runImmediately: Bool) {
        automaticProbeTask?.cancel()
        automaticProbeTask = nil
        cancelAutomaticProbes()
        guard tunnelStatePrepared, isForeground, settings.autoProbeProfiles,
              !isTunnelBusy, systemTunnelDisconnected else { return }
        if runImmediately { pingAllAutomatically() }
        let interval = UInt64(settings.probeIntervalSeconds) * 1_000_000_000
        automaticProbeTask = Task { [weak self] in
            while !Task.isCancelled {
                do { try await Task.sleep(nanoseconds: interval) }
                catch { return }
                guard let self else { return }
                self.pingAllAutomatically()
            }
        }
    }

    private func cancelAutomaticProbes() {
        let queued = queuedProbes.filter(\.automatic)
        queuedProbes.removeAll(where: \.automatic)
        for request in queued {
            queuedOrActiveProbeIDs.remove(request.profile.id)
            if reachability[request.profile.id] == .checking {
                reachability[request.profile.id] = .idle
            }
        }
        for id in automaticProbeIDs {
            activeProbeTasks[id]?.cancel()
            if reachability[id] == .checking { reachability[id] = .idle }
        }
        // A bounded native UDP call keeps its worker until completion. Repeated toggles
        // cannot create additional workers while an earlier cancellation is draining.
    }

    private func pingAllAutomatically() {
        let now = ProcessInfo.processInfo.systemUptime
        guard ProfileAutoProbePolicy.canStartSweep(
            enabled: settings.autoProbeProfiles && tunnelStatePrepared && !profileStoreLoadRejected,
            foreground: isForeground,
            tunnelBusy: isTunnelBusy, systemDisconnected: systemTunnelDisconnected,
            now: now, lastSweep: lastProbeSweep
        ) else { return }
        lastProbeSweep = now
        profiles.forEach { enqueueProbe($0, automatic: true) }
    }

    func ping(_ profile: Profile) { enqueueProbe(profile, automatic: false) }

    private func enqueueProbe(_ profile: Profile, automatic: Bool) {
        guard profiles.contains(where: { $0.id == profile.id && $0.configText == profile.configText }),
              queuedOrActiveProbeIDs.insert(profile.id).inserted else { return }
        reachability[profile.id] = .checking
        queuedProbes.append(ProbeRequest(profile: profile, automatic: automatic))
        startQueuedProbes()
    }

    private func startQueuedProbes() {
        while activeProbeCount < Self.maximumConcurrentProbes, !queuedProbes.isEmpty {
            let request = queuedProbes.removeFirst()
            let profile = request.profile
            activeProbeCount += 1
            if request.automatic { automaticProbeIDs.insert(profile.id) }
            activeProbeTasks[profile.id] = Task { [weak self] in
                guard let self else { return }
                if !Task.isCancelled { await runProbe(profile) }
                if reachability[profile.id] == .checking { reachability[profile.id] = .idle }
                activeProbeCount -= 1
                activeProbeTasks.removeValue(forKey: profile.id)
                automaticProbeIDs.remove(profile.id)
                queuedOrActiveProbeIDs.remove(profile.id)
                startQueuedProbes()
            }
        }
    }

    private func runProbe(_ profile: Profile) async {
        let revision = probeRevision
        let activeID = activeProfileID
        let phase = tunnelSnapshot.phase
        let connectedAt = tunnelSnapshot.connectedAt
        let result: ReachabilityState
        do {
            let config = try VPNConfig(parsing: profile.configText)
            if phase.isActive && profile.id == tunnelSnapshot.displayedProfileID(selected: activeID) {
                // The inner gateway is not a VPN protocol listener. Sending AUTH
                // or TCP SYN to the external port at that address falsely marked
                // a working tunnel down. iOS currently has no qualified in-tunnel
                // RTT probe; publish provider state without inventing a latency.
                result = .activeTunnel(phase)
            } else if config.isUDP {
                let profileText = try config.toTransportProbeINI()
                let milliseconds = try await Task.detached(priority: .utility) {
                    Int(try QeliNativeCore.udpProbe(
                        config: profileText, timeoutMilliseconds: 1_500
                    ))
                }.value
                result = .reachable(milliseconds: milliseconds)
            } else {
                let milliseconds = try await ReachabilityProbe.tcp(
                    host: config.serverAddress, port: config.port, timeout: 3
                )
                result = .reachable(milliseconds: milliseconds)
            }
        } catch {
            result = .unavailable(error.localizedDescription)
        }
        guard !Task.isCancelled, probeRevision == revision, activeProfileID == activeID,
              tunnelSnapshot.phase == phase, tunnelSnapshot.connectedAt == connectedAt,
              profiles.contains(where: { $0.id == profile.id && $0.configText == profile.configText }) else { return }
        reachability[profile.id] = result
    }

    func pingAll() {
        lastProbeSweep = ProcessInfo.processInfo.systemUptime
        profiles.forEach(ping)
    }

    func makeDiagnosticReport(lastError: Bool) throws -> DiagnosticReportExport {
        try sharedTunnelStore.diagnosticReport(lastError: lastError)
    }

    func clearLog() {
        do {
            try sharedTunnelStore.clearDiagnostics()
            logLines = []
        } catch { present(error, title: "Could not clear diagnostics") }
    }

    func refreshLog() { logLines = sharedTunnelStore.logLines() }

    func checkForUpdates() {
        guard hasPrivateUpdatePath else {
            alert = AppAlert(
                title: "Private tunnel required",
                message: "Update checks require a connected full-tunnel profile with IPv4/IPv6 leak protection, no LAN bypass and no custom excluded routes."
            )
            return
        }
        runUpdateCheck(notifyWhenAvailable: false, automatic: false)
    }

    func makeBackup(passphrase: String) async throws -> Data {
        guard !profileStoreLoadRejected else {
            throw ProfileStoreError.unavailableAfterLoadFailure
        }
        let archiveSnapshot = archive
        let store = profileStore
        let json = try await Task.detached(priority: .userInitiated) {
            try store.exportJSON(archiveSnapshot)
        }.value
        guard !passphrase.isEmpty else { return json }
        let encrypted = try await Task.detached(priority: .userInitiated) {
            try BackupCrypto.encrypt(json, passphrase: passphrase)
        }.value
        guard encrypted.count <= ProfileStore.maximumBackupFileBytes else {
            throw ProfileStoreError.archiveTooLarge
        }
        return encrypted
    }

    func decodeBackup(_ data: Data, passphrase: String) async throws -> ProfileArchive {
        guard data.count <= ProfileStore.maximumBackupFileBytes else {
            throw ProfileStoreError.archiveTooLarge
        }
        let plaintext: Data
        if BackupCrypto.isEncrypted(data) {
            plaintext = try await Task.detached(priority: .userInitiated) {
                try BackupCrypto.decrypt(data, passphrase: passphrase)
            }.value
        } else {
            plaintext = data
        }
        let store = profileStore
        return try await Task.detached(priority: .userInitiated) {
            try store.importJSON(plaintext)
        }.value
    }

    func replaceProfiles(with archive: ProfileArchive) {
        guard !profileInUse else {
            alert = AppAlert(title: "Tunnel active", message: "Disconnect before restoring profiles.")
            return
        }
        let previous = self.archive
        self.archive = archive
        if persistArchive(rollbackTo: previous, replacingUnreadableStore: true) {
            reachability.removeAll()
        }
    }

    /// Resolve a localization key in the *selected* UI language.
    ///
    /// Views get this for free from `\.locale`, but that environment value doesn't reach
    /// model code, so anything built here (alerts, formatted messages) has to look the
    /// string up in the right `.lproj` explicitly.
    func localized(_ key: String) -> String {
        guard let path = Bundle.main.path(forResource: settings.language.rawValue, ofType: "lproj"),
              let bundle = Bundle(path: path) else {
            return NSLocalizedString(key, comment: "")
        }
        return NSLocalizedString(key, bundle: bundle, comment: "")
    }

    func present(_ error: Error, title: String) {
        // Translate known app error keys; arbitrary system/server descriptions remain verbatim.
        alert = AppAlert(title: title, message: localized(error.localizedDescription), isLiteralMessage: true)
    }

    private func commitArchive(replacingUnreadableStore: Bool = false) throws {
        guard !profileStoreLoadRejected || replacingUnreadableStore else {
            throw ProfileStoreError.unavailableAfterLoadFailure
        }
        try profileStore.save(archive)
        profileStoreLoadRejected = false
        let previousActiveID = activeProfileID
        let previousConfigs = Dictionary(uniqueKeysWithValues: profiles.map { ($0.id, $0.configText) })
        profiles = archive.profiles
        let currentConfigs = Dictionary(uniqueKeysWithValues: profiles.map { ($0.id, $0.configText) })
        for id in Array(reachability.keys) where currentConfigs[id] == nil || currentConfigs[id] != previousConfigs[id] {
            reachability.removeValue(forKey: id)
        }
        // Remove only queued IDs; an active native probe keeps its slot until its bounded
        // call returns, so a replacement cannot exceed the four-worker limit.
        let obsolete = queuedProbes.filter { currentConfigs[$0.profile.id] != $0.profile.configText }
        queuedProbes.removeAll { currentConfigs[$0.profile.id] != $0.profile.configText }
        for request in obsolete { queuedOrActiveProbeIDs.remove(request.profile.id) }
        synchronizeActiveProfile()
        if managedConfiguration.hasActiveProfilePolicy {
            Task { [weak self] in
                await self?.refreshManagedConfiguration(forceVPNPolicy: true)
            }
        } else if effectiveOnDemandEnabled && (previousActiveID != activeProfileID
                    || activeProfileID.map({ previousConfigs[$0] != currentConfigs[$0] }) == true) {
            let revision = tunnelManager.reserveOnDemandUpdate()
            Task { [weak self] in
                guard let self else { return }
                do {
                    try await updateOnDemand(settings: effectiveSettings, revision: revision)
                } catch is CancellationError {
                } catch {
                    present(error, title: "VPN settings")
                }
            }
        }
    }

    func refreshManagedConfiguration(forceVPNPolicy: Bool = false) async {
        do {
            try await managedPolicyGate.withLock {
                // Load MDM inside the serialized transaction. Loading before the wait
                // would allow an older captured policy to overwrite a newer refresh.
                await reconcileManagedConfiguration(forceVPNPolicy: forceVPNPolicy)
            }
        } catch is CancellationError {
        } catch {
            present(error, title: "Managed VPN policy")
        }
    }

    private func reconcileManagedConfiguration(forceVPNPolicy: Bool) async {
        let previous = managedConfiguration
        let previousEffectiveOnDemand = effectiveOnDemandEnabled
        let current = ManagedConfigurationReader().load()
        managedConfiguration = current
        synchronizeActiveProfile()
        WidgetControlBridge.setWidgetControlsEnabled(
            current.widgetControlsEnabled ?? true
        )

        let currentEffectiveOnDemand = effectiveOnDemandEnabled
        let managedProfileChanged = previous.hasActiveProfilePolicy != current.hasActiveProfilePolicy
            || previous.activeProfileID != current.activeProfileID
        let shouldApplyProfile = forceVPNPolicy
            ? current.hasActiveProfilePolicy
            : managedProfileChanged
        let shouldApplyOnDemand = forceVPNPolicy
            ? current.onDemandEnabled != nil
            : previousEffectiveOnDemand != currentEffectiveOnDemand
                && (previous.onDemandEnabled != nil || current.onDemandEnabled != nil)
        guard shouldApplyProfile || shouldApplyOnDemand else { return }
        do {
            try await tunnelManager.prepare()
            if shouldApplyProfile {
                let profile: Profile?
                if current.hasActiveProfilePolicy {
                    guard let managedID = current.activeProfileID else {
                        try await failClosedForManagedProfilePolicy()
                        throw ManagedConfigurationError.profileNotFound(nil)
                    }
                    profile = profiles.first(where: { $0.id == managedID })
                } else {
                    profile = activeProfile
                }
                guard let profile else {
                    if current.hasActiveProfilePolicy {
                        try await failClosedForManagedProfilePolicy()
                    }
                    throw ManagedConfigurationError.profileNotFound(
                        current.activeProfileID ?? previous.activeProfileID
                    )
                }
                try await tunnelManager.applyProfileConfiguration(
                    profile: profile,
                    managedProfile: current.hasActiveProfilePolicy,
                    settings: { self.effectiveSettings }
                )
            } else {
                let onDemandRevision = tunnelManager.reserveOnDemandUpdate()
                try await updateOnDemand(settings: effectiveSettings, revision: onDemandRevision)
            }
        } catch is CancellationError {
        } catch {
            present(error, title: "Managed VPN policy")
        }
    }

    private func synchronizeActiveProfile() {
        if managedConfiguration.hasActiveProfilePolicy {
            activeProfileID = managedConfiguration.activeProfileID.flatMap { managedID in
                archive.profiles.contains(where: { $0.id == managedID }) ? managedID : nil
            }
        } else {
            activeProfileID = archive.activeProfileID
        }
    }

    @discardableResult
    private func persistArchive(
        rollbackTo previous: ProfileArchive,
        replacingUnreadableStore: Bool = false
    ) -> Bool {
        do {
            try commitArchive(replacingUnreadableStore: replacingUnreadableStore)
            return true
        } catch {
            // Roll back from the in-memory snapshot first. Reloading the store can fail for the
            // same reason as the save; relying on that second I/O operation left `archive`
            // mutated while the published profile list still described the old state.
            archive = (try? profileStore.load()) ?? previous
            profiles = archive.profiles
            synchronizeActiveProfile()
            present(error, title: "Could not save profiles")
            return false
        }
    }

    private func maybeCheckForUpdates() {
        guard settings.checkForUpdates,
              !automaticUpdateChecked,
              updateCheckState != .checking,
              hasPrivateUpdatePath else { return }
        automaticUpdateChecked = true
        runUpdateCheck(notifyWhenAvailable: true, automatic: true)
    }

    /// Invalidate the current request synchronously and return its Task so callers that are
    /// about to remove the packet tunnel can wait for URLSession cancellation to finish.
    @discardableResult
    private func cancelUpdateCheck(resetAutomatic: Bool) -> Task<Void, Never>? {
        if resetAutomatic { automaticUpdateChecked = false }
        guard updateTask != nil || updateCheckState == .checking else { return nil }
        let task = updateTask
        updateCheckGeneration &+= 1
        task?.cancel()
        updateTask = nil
        updateTaskIsAutomatic = false
        updateCheckState = .idle
        return task
    }

    private func cancelUpdateCheckBeforeTunnelTeardown() async {
        let task = cancelUpdateCheck(resetAutomatic: true)
        await task?.value
    }

    /// Keep update checks suppressed across every suspension point in the managed
    /// fail-closed transaction. `prepare()`/preference reloads may publish an intermediate
    /// connected snapshot; without this guard that publication could start a fresh automatic
    /// request after the cancellation barrier but before NetworkExtension removes the tunnel.
    private func failClosedForManagedProfilePolicy() async throws {
        updateTeardownsInProgress += 1
        defer { updateTeardownsInProgress -= 1 }
        await cancelUpdateCheckBeforeTunnelTeardown()
        try await tunnelManager.failClosedForManagedProfilePolicy()
    }

    private func runUpdateCheck(notifyWhenAvailable: Bool, automatic: Bool) {
        guard updateCheckState != .checking else { return }
        updateCheckState = .checking
        updateTask?.cancel()
        updateCheckGeneration &+= 1
        let generation = updateCheckGeneration
        updateTaskIsAutomatic = automatic
        updateTask = Task { [weak self] in
            guard let self else { return }
            defer {
                // An invalidated request must never clear or relabel a newer generation.
                if updateCheckGeneration == generation {
                    updateTask = nil
                    updateTaskIsAutomatic = false
                }
            }
            do {
                let info = try await UpdateChecker.check(currentVersion: AppConstants.version)
                guard updateCheckGeneration == generation else { return }
                if !automatic && settings.checkForUpdates {
                    // A completed manual check already satisfies the opt-in once-per-launch
                    // policy; do not immediately repeat the same request automatically.
                    automaticUpdateChecked = true
                }
                if info.isNewer {
                    updateCheckState = .available(info)
                    sharedTunnelStore.appendLog("Update available: \(info.latest)")
                    logLines = sharedTunnelStore.logLines()
                    if notifyWhenAvailable {
                        alert = AppAlert(
                            title: "Update available",
                            message: String(
                                format: localized("Qeli %@ is available. Open Settings to view the release."),
                                info.latest
                            ),
                            isLiteralMessage: true
                        )
                    }
                } else {
                    updateCheckState = .current
                }
            } catch is CancellationError {
                if updateCheckGeneration == generation {
                    updateCheckState = .idle
                    if automatic { automaticUpdateChecked = false }
                }
            } catch {
                if updateCheckGeneration == generation {
                    if !automatic && settings.checkForUpdates {
                        automaticUpdateChecked = true
                    }
                    updateCheckState = .failed(error.localizedDescription)
                }
            }
        }
    }

    private var hasPrivateUpdatePath: Bool {
        guard updateTeardownsInProgress == 0,
              tunnelManager.systemStatus == .connected,
              tunnelSnapshot.phase == .connected else { return false }
        // Profiles can be edited while their previous config is still active. The provider
        // publishes this from the immutable config it actually loaded, so never re-derive the
        // decision from the current contents of the profile editor.
        return tunnelSnapshot.privateUpdatePath == true
    }

}

private enum ReachabilityProbe {
    static func tcp(host: String, port: Int, timeout: TimeInterval) async throws -> Int {
        guard let rawPort = UInt16(exactly: port), let networkPort = NWEndpoint.Port(rawValue: rawPort) else {
            throw URLError(.badURL)
        }
        let connection = NWConnection(host: NWEndpoint.Host(host), port: networkPort, using: .tcp)
        let start = DispatchTime.now().uptimeNanoseconds
        let completion = CancellableProbeCompletion<Int> {
            connection.stateUpdateHandler = nil
            connection.cancel()
        }
        let outcome = await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                completion.park(continuation)
                completion.start {
                    connection.stateUpdateHandler = { state in
                        switch state {
                        case .ready:
                            let elapsed = DispatchTime.now().uptimeNanoseconds - start
                            completion.finish(.success(Int(elapsed / 1_000_000)))
                        case .failed(let error):
                            completion.finish(.failure(error))
                        case .cancelled:
                            completion.finish(.failure(CancellationError()))
                        default:
                            break
                        }
                    }
                    connection.start(queue: DispatchQueue.global(qos: .utility))
                    DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + timeout) {
                        completion.finish(.failure(URLError(.timedOut)))
                    }
                }
            }
        } onCancel: {
            completion.finish(.failure(CancellationError()))
        }
        try Task.checkCancellation()
        return try outcome.get()
    }

}

private enum ManagedConfigurationError: LocalizedError {
    case profileNotFound(UUID?)

    var errorDescription: String? {
        switch self {
        case .profileNotFound(let id):
            let suffix = id.map { " (\($0.uuidString))" } ?? ""
            return "The managed Qeli profile is not present on this device\(suffix)."
        }
    }
}

private extension String {
    var nonEmpty: String? { isEmpty ? nil : self }
}
