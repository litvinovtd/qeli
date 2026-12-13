import SwiftUI
import WidgetKit

struct QeliStatusEntry: TimelineEntry {
    let date: Date
    let snapshot: TunnelSnapshot
}

struct QeliStatusProvider: TimelineProvider {
    func placeholder(in context: Context) -> QeliStatusEntry {
        QeliStatusEntry(
            date: Date(),
            snapshot: TunnelSnapshot(phase: .connected, message: "Tunnel active", connectedAt: Date())
        )
    }

    func getSnapshot(in context: Context, completion: @escaping (QeliStatusEntry) -> Void) {
        completion(QeliStatusEntry(date: Date(), snapshot: SharedTunnelStore().snapshot()))
    }

    func getTimeline(in context: Context, completion: @escaping (Timeline<QeliStatusEntry>) -> Void) {
        let now = Date()
        let snapshot = SharedTunnelStore().snapshot()
        let refreshInterval: TimeInterval = snapshot.phase.isActive ? 60 : 15 * 60
        completion(Timeline(
            entries: [QeliStatusEntry(date: now, snapshot: snapshot)],
            policy: .after(now.addingTimeInterval(refreshInterval))
        ))
    }
}

struct QeliStatusWidgetView: View {
    let entry: QeliStatusEntry
    @Environment(\.widgetFamily) private var family

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Image(systemName: entry.snapshot.phase == .connected ? "shield.fill" : "shield")
                    .foregroundStyle(statusTint)
                Text("Qeli")
                    .font(.headline)
                Spacer()
                Circle()
                    .fill(statusTint)
                    .frame(width: 8, height: 8)
            }

            Text(statusTitle)
                .font(family == .systemSmall ? .title3.bold() : .title2.bold())
                .lineLimit(1)

            if family == .systemMedium {
                statusDetail
                    .privacySensitive()
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
            }

            Spacer(minLength: 0)

            Button(intent: QeliToggleConnectionIntent(connect: entry.snapshot.phase.widgetActionConnects)) {
                Label(actionTitle, systemImage: entry.snapshot.phase.isActive ? "stop.fill" : "play.fill")
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .tint(entry.snapshot.phase.isActive ? .red : .green)
        }
        .containerBackground(for: .widget) {
            LinearGradient(
                colors: [Color.black, Color(red: 0.05, green: 0.12, blue: 0.11)],
                startPoint: .topLeading,
                endPoint: .bottomTrailing
            )
        }
        .widgetURL(WidgetControlBridge.statusURL)
    }

    private var actionTitle: LocalizedStringKey {
        entry.snapshot.phase.widgetActionConnects ? "Connect" : "Disconnect"
    }

    private var statusTitle: LocalizedStringKey {
        switch entry.snapshot.phase {
        case .disconnected: return "Disconnected"
        case .preparing: return "Preparing"
        case .connecting: return "Connecting"
        case .connected: return "Connected"
        case .waiting: return "On Demand waiting"
        case .reconnecting: return "Reconnecting"
        case .disconnecting: return "Disconnecting"
        case .error: return "Needs attention"
        }
    }

    @ViewBuilder
    private var statusDetail: some View {
        if let error = entry.snapshot.error, !error.isEmpty {
            Text(error)
        } else if let address = entry.snapshot.clientAddress {
            Text("Client address: \(address)")
        } else if entry.snapshot.message.isEmpty {
            Text("Open Qeli to choose an active profile.")
        } else {
            Text(LocalizedStringKey(entry.snapshot.message))
        }
    }

    private var statusTint: Color {
        switch entry.snapshot.phase {
        case .connected: return .green
        case .preparing, .connecting, .reconnecting, .waiting, .disconnecting: return .orange
        case .disconnected, .error: return .secondary.opacity(0.5)
        }
    }
}

struct QeliStatusWidget: Widget {
    let kind = AppConstants.statusWidgetKind

    var body: some WidgetConfiguration {
        StaticConfiguration(kind: kind, provider: QeliStatusProvider()) { entry in
            QeliStatusWidgetView(entry: entry)
                .environment(\.locale, SettingsStore().load().language.locale)
        }
        .configurationDisplayName("Qeli VPN Status")
        .description("View VPN status and connect or disconnect the active profile.")
        .supportedFamilies([.systemSmall, .systemMedium])
    }
}
