import ApassyCompanionKit
import SwiftUI

/// The runs that wait, then the open access requests, as the cards of Requests. `CompanionView`
/// puts it under the floating status capsule.
struct InboxView: View {
    let session: SessionModel
    /// The run in the sheet. It is a copy of the run as the owner opened it.
    @State private var opened: PendingRun?

    var body: some View {
        content
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .r9SurfaceBackground()
            .sheet(item: $opened) { run in
                RunDetailView(session: session, run: run)
                    .r9Sheet()
            }
    }

    @ViewBuilder
    private var content: some View {
        if session.showsConnectionScreen(rows: session.waitingCount) {
            ConnectionUnavailableView(session: session)
        } else if session.waitingCount == 0 {
            ContentUnavailableView(
                "Nothing waits", systemImage: "tray",
                description: Text("When an agent needs your approval, the run shows here."))
        } else {
            list
        }
    }

    /// A section title. While the Mac does not answer, the list is the last one that arrived.
    private func header(_ title: String) -> String {
        session.state == .connected ? title : "\(title) (last known, not up to date)"
    }

    private var list: some View {
        RequestsList {
            if !session.runs.isEmpty {
                R9SectionHeader(header("Waiting for you"))
                ForEach(session.runs) { run in
                    R9Card {
                        Button { opened = run } label: {
                            RunRow(run: run, timeout: session.approvalTimeout, fetchedAt: session.fetchedAt)
                        }
                        .buttonStyle(RequestsRowButtonStyle())
                    }
                }
            }
            if !session.accessRequests.isEmpty {
                R9SectionHeader(header("Access requests"))
                ForEach(session.accessRequests) { request in
                    R9Card {
                        AccessRequestRow(request: request, isDenying: session.denying.contains(request.id)) {
                            Task { await session.deny(request) }
                        }
                    }
                }
            }
        }
        .scrollEdgeEffectStyle(.soft, for: .top)
        .refreshable { await session.refresh() }
    }
}

/// The state of the connection as a full screen, for when there is no inbox to show.
struct ConnectionUnavailableView: View {
    let session: SessionModel
    @Environment(\.openURL) private var openURL

    var body: some View {
        switch session.state {
        case .connecting:
            ProgressView("Connecting to \(session.macName)")
        case .connected:
            ProgressView()
        case .unreachable:
            unavailable("Mac not reachable", "wifi.exclamationmark", CompanionError.notReachable.errorDescription)
        case .localNetworkDenied:
            unavailable(
                "Allow local network access", "network.slash", CompanionError.localNetworkDenied.errorDescription,
                showsSettings: true)
        case .pinMismatch:
            unavailable(
                "Not the Mac you paired with", "exclamationmark.shield",
                CompanionError.pinMismatchOnAllHosts.errorDescription, showsForget: true)
        case .problem(let message):
            unavailable("Problem with the Mac", "exclamationmark.triangle", message)
        }
    }

    private func unavailable(
        _ title: String, _ symbol: String, _ message: String?, showsSettings: Bool = false,
        showsForget: Bool = false
    ) -> some View {
        ContentUnavailableView {
            Label(title, systemImage: symbol)
        } description: {
            Text(message ?? "")
        } actions: {
            Button("Try again") { Task { await session.refresh() } }
                .buttonStyle(RequestsLinkButtonStyle())
            if showsSettings {
                Button("Open Settings") {
                    if let url = URL(string: UIApplication.openSettingsURLString) { openURL(url) }
                }
                .buttonStyle(RequestsLinkButtonStyle())
            }
            if showsForget {
                ForgetMacButton(session: session)
                    .buttonStyle(RequestsLinkButtonStyle())
            }
        }
    }
}

#if DEBUG
    #Preview("Inbox") {
        CompanionView(session: .preview())
    }

    #Preview("Nothing waits") {
        CompanionView(session: .preview(inbox: Inbox(runs: [], accessRequests: [], activity: [])))
    }

    #Preview("Not reachable") {
        CompanionView(session: .preview(inbox: nil, state: .unreachable))
    }

    #Preview("Not reachable, nothing waited") {
        CompanionView(session: .preview(inbox: Inbox(runs: [], accessRequests: [], activity: []), state: .unreachable))
    }

    #Preview("Not the paired Mac") {
        CompanionView(session: .preview(state: .pinMismatch))
    }
#endif
