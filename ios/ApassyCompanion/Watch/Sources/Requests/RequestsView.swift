import ApassyVaultKit
import SwiftUI

/// A1: one inbox of the access requests and the run questions (ADR 0051), the ones that wait first.
/// The gear opens This watch.
struct RequestsView: View {
    @Bindable var model: WatchAppModel
    /// The first list took more than about 2 s: show the empty or error state, not a spinner.
    @State private var checkedLong = false

    private var requests: WatchRequestsModel { model.requests }

    var body: some View {
        // Redraws at each expiry, so a row says "Expired" on time; there is no countdown. The
        // timeline only triggers the redraw: the rows use the real time.
        TimelineView(.explicit(requests.expiries)) { _ in
            content(at: .now)
        }
        .navigationTitle("Requests")
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Button("This watch", systemImage: "gearshape") { model.showsSettings = true }
                    .labelStyle(.iconOnly)
            }
        }
        .sheet(isPresented: $model.showsSettings) {
            ThisWatchView(model: model)
        }
        .task(id: model.isLive) {
            guard model.isLive else { return }
            await model.liveUpdates()
        }
        // Restarts when the list is dropped in the background and read again.
        .task(id: requests.loaded) {
            checkedLong = false
            guard !requests.loaded else { return }
            do { try await Task.sleep(for: .seconds(2)) } catch { return }
            checkedLong = true
        }
    }

    @ViewBuilder
    private func content(at date: Date) -> some View {
        let inbox = requests.inbox(at: date)
        if inbox.isEmpty {
            if !requests.loaded && !checkedLong {
                ProgressView("Checking…")
            } else {
                // The Digital Crown scrolls a long reason; nothing is cut off at the bottom.
                ScrollView {
                    emptyState
                        .scenePadding(.horizontal)
                }
                .defaultScrollAnchor(WatchLaunch.scrollAnchor)
            }
        } else {
            List {
                if let notice = requests.inboxNotice {
                    Section {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(verbatim: notice.title)
                                .font(.headline)
                            Text(verbatim: notice.message)
                                .font(.footnote)
                        }
                        .fixedSize(horizontal: false, vertical: true)
                    }
                }
                Section {
                    ForEach(inbox) { row in
                        switch row {
                        case .access(let request):
                            NavigationLink(value: WatchRoute.request(request.id)) {
                                RequestRow(request: request, date: date)
                            }
                        case .run(let run):
                            NavigationLink(value: WatchRoute.run(run.id)) {
                                RunRow(run: run, date: date)
                            }
                        }
                    }
                } footer: {
                    footer
                }
            }
        }
    }

    /// The list is empty: why, or that nothing waits.
    @ViewBuilder
    private var emptyState: some View {
        if let notice = requests.inboxNotice {
            ContentUnavailableView {
                Label(notice.title, systemImage: "exclamationmark.triangle")
            } description: {
                Text(verbatim: notice.message)
            }
        } else if let failure = requests.failure {
            ContentUnavailableView {
                Label("Can't check for requests", systemImage: "wifi.exclamationmark")
            } description: {
                Text(verbatim: failure)
            }
        } else {
            ContentUnavailableView {
                Label("No requests waiting", systemImage: "checkmark.shield")
            } description: {
                Text("When an agent asks for a credential or to run a command, the request appears here.")
                if let connection {
                    Text(verbatim: connection)
                        .privacySensitive()
                }
                if let reason = requests.allowOffReason {
                    Text(verbatim: reason)
                }
            }
        }
    }

    @ViewBuilder
    private var footer: some View {
        if let since = requests.offlineSince {
            Text(verbatim: "Offline. Showing requests from \(since.formatted(date: .omitted, time: .shortened)).")
        } else {
            VStack(alignment: .leading, spacing: 4) {
                if let connection {
                    Text(verbatim: connection)
                        .privacySensitive()
                }
                if let reason = requests.allowOffReason {
                    Text(verbatim: reason)
                }
            }
        }
    }

    /// The vault this watch answers for (escaped by the model).
    private var connection: String? {
        model.vaultName.map { "Connected to “\($0)”." }
    }
}

#Preview("Requests") {
    WatchRootView(model: WatchPreview.model(.requests))
}

#Preview("Empty") {
    WatchRootView(model: WatchPreview.model(.empty))
}
