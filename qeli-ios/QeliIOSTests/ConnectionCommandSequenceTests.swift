import Foundation
import XCTest
@testable import Qeli

final class ConnectionCommandSequenceTests: XCTestCase {
    private enum FixtureError: Error { case save, reload }

    @MainActor
    func testNewConnectSupersedesDisconnectWhileUpdateCancellationIsPending() async throws {
        let sequence = ConnectionCommandSequence()
        let disconnect = sequence.begin()
        let entered = AsyncResultCompletion<Void>()
        let release = AsyncResultCompletion<Void>()
        defer { release.finish(.success(())) }
        var stopped = false

        let pending = Task {
            try await sequence.stop(disconnect, prepare: {
                entered.finish(.success(()))
                _ = await withCheckedContinuation { release.park($0) }
            }, stopTunnel: { stopped = true })
        }
        let admission = await withCheckedContinuation { entered.park($0) }
        try admission.get()
        let connect = sequence.begin()
        release.finish(.success(()))

        do { try await pending.value; XCTFail("The old Disconnect must not stop the VPN") }
        catch is CancellationError {}
        XCTAssertFalse(stopped)
        XCTAssertNoThrow(try sequence.check(connect))
    }

    @MainActor
    func testCurrentDisconnectStopsOnlyAfterUpdateDrain() async throws {
        let sequence = ConnectionCommandSequence()
        let disconnect = sequence.begin()
        var steps: [String] = []
        try await sequence.stop(disconnect, prepare: {
            steps.append("drained")
        }, stopTunnel: {
            steps.append("stopped")
        })
        XCTAssertEqual(steps, ["drained", "stopped"])
    }

    @MainActor
    func testSaveFailureRestoresUnsavedSettingsAndSkipsReload() async throws {
        var restored = false
        var reloaded = false
        do {
            try await OnDemandPreferenceCommit.run(
                save: { throw FixtureError.save },
                reload: { reloaded = true },
                restoreUnsaved: { restored = true })
            XCTFail("Expected write failure")
        } catch FixtureError.save {}
        XCTAssertTrue(restored)
        XCTAssertFalse(reloaded)
    }

    @MainActor
    func testReloadFailureDoesNotRollBackAcknowledgedSave() async throws {
        var saved = false
        var restored = false
        do {
            try await OnDemandPreferenceCommit.run(
                save: { saved = true },
                reload: { throw FixtureError.reload },
                restoreUnsaved: { restored = true })
            XCTFail("Expected reload failure after a save")
        } catch is OnDemandPreferencesReloadError {}
        XCTAssertTrue(saved)
        XCTAssertFalse(restored)
    }

    @MainActor
    func testWidgetWaitsForObservedResultInsteadOfAcknowledgingSubmission() async throws {
        let sequence = ConnectionCommandSequence()
        let connect = sequence.begin()
        let checked = AsyncResultCompletion<Void>()
        var ready = false
        var finished = false
        let pending = Task {
            let confirmed = try await sequence.waitUntil(connect, timeout: .seconds(5)) {
                checked.finish(.success(()))
                return ready
            }
            finished = true
            return confirmed
        }
        let first = await withCheckedContinuation { checked.park($0) }
        try first.get()
        XCTAssertFalse(finished)
        ready = true
        let confirmed = try await pending.value
        XCTAssertTrue(confirmed)
    }

    @MainActor
    func testWidgetTimeoutDoesNotConfirmPendingState() async throws {
        let sequence = ConnectionCommandSequence()
        let connect = sequence.begin()
        let confirmed = try await sequence.waitUntil(connect, timeout: .zero) { false }
        XCTAssertFalse(confirmed)
    }

    func testWidgetConfirmationRequiresAuthenticatedConnectionForRequestedProfile() {
        let requested = UUID()
        let other = UUID()
        var snapshot = TunnelSnapshot(phase: .connected, profileID: requested)
        XCTAssertTrue(snapshot.confirmsWidgetConnection(systemConnected: true, requestedProfileID: requested))
        XCTAssertFalse(snapshot.confirmsWidgetConnection(systemConnected: true, requestedProfileID: other))
        XCTAssertFalse(snapshot.confirmsWidgetConnection(systemConnected: false, requestedProfileID: requested))
        XCTAssertFalse(snapshot.confirmsWidgetConnection(systemConnected: true, requestedProfileID: nil))
        for phase in [TunnelPhase.waiting, .connecting, .reconnecting, .disconnecting, .error, .disconnected] {
            snapshot.phase = phase
            XCTAssertFalse(phase.widgetIsConnected)
            XCTAssertFalse(snapshot.confirmsWidgetConnection(systemConnected: true, requestedProfileID: requested))
        }
    }

    func testWidgetLabelsUseExplicitCommandsForTheirDisplayedPhase() {
        XCTAssertTrue(TunnelPhase.disconnected.widgetActionConnects)
        XCTAssertFalse(TunnelPhase.connected.widgetActionConnects)
        XCTAssertFalse(TunnelPhase.waiting.widgetActionConnects)
    }

    #if canImport(AppIntents)
    func testWidgetIntentCarriesTheRequestedValueAndRejectsLegacyAmbiguity() {
        XCTAssertEqual(QeliToggleConnectionIntent(connect: true).connect, true)
        XCTAssertEqual(QeliToggleConnectionIntent(connect: false).connect, false)
        XCTAssertNil(QeliToggleConnectionIntent().connect)
    }
    #endif
}
