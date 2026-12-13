import Foundation

/// A newer Connect or Disconnect supersedes the older action across suspension points.
@MainActor
final class ConnectionCommandSequence {
    private var revision: UInt64 = 0

    var hasStarted: Bool { revision != 0 }

    func begin() -> UInt64 {
        revision &+= 1
        return revision
    }

    func isCurrent(_ command: UInt64) -> Bool { command == revision }

    func check(_ command: UInt64) throws {
        try Task.checkCancellation()
        guard isCurrent(command) else { throw CancellationError() }
    }

    func waitUntil(
        _ command: UInt64,
        timeout: Duration,
        completed: @MainActor () throws -> Bool
    ) async throws -> Bool {
        let clock = ContinuousClock()
        let deadline = clock.now.advanced(by: timeout)
        while true {
            try check(command)
            if try completed() { return true }
            let now = clock.now
            guard now < deadline else { return false }
            try await clock.sleep(until: min(now.advanced(by: .milliseconds(200)), deadline))
        }
    }

    func stop(
        _ command: UInt64,
        prepare: @MainActor () async -> Void,
        stopTunnel: @MainActor () -> Void
    ) async throws {
        try check(command)
        await prepare()
        try check(command)
        stopTunnel()
    }
}

struct OnDemandPreferencesReloadError: LocalizedError {
    var errorDescription: String? {
        "On Demand settings were saved, but iOS could not reload them. Try again."
    }
}

/// A reload error cannot undo a write that NetworkExtension already acknowledged.
@MainActor
enum OnDemandPreferenceCommit {
    static func run(
        save: @MainActor () async throws -> Void,
        reload: @MainActor () async throws -> Void,
        restoreUnsaved: @MainActor () -> Void
    ) async throws {
        do { try await save() }
        catch {
            restoreUnsaved()
            throw error
        }
        do { try await reload() }
        catch { throw OnDemandPreferencesReloadError() }
    }
}
