import SwiftUI

/// The start screen's "Use a Vault from Apassy Connect" (`ui::sync::relay::connect_open_screen`):
/// a Mac without a vault adds itself to the account with the code of another device, or
/// signs in, then opens one of the account's vaults with its passphrase.
struct StartConnectView: View {
    @Environment(AppModel.self) private var app
    @State private var connect: ConnectModel?

    var body: some View {
        Group {
            if let connect, let data = connect.startData, Self.noVault(data) {
                // The account has no vault for this Mac: an empty state, not a list header.
                ContentUnavailableView {
                    Label("No Vault for This Mac Yet", systemImage: "network")
                } description: {
                    Text("On the other Mac, turn on sync through Apassy Connect in Settings › Devices. The vault shows here.")
                } actions: {
                    Button("Check Again") { Task { await connect.run("connect_stores_again") } }
                    back
                }
            } else {
                VStack(spacing: 20) {
                    Image(systemName: "network")
                        .font(.system(size: 44))
                        .foregroundStyle(.tint)
                        .accessibilityHidden(true)
                    VStack(spacing: 6) {
                        Text("Use a Vault from Apassy Connect").font(.title2.weight(.semibold))
                        Text("Open a vault of your Apassy Connect account with its passphrase.")
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                    }
                    if let connect, let data = connect.startData {
                        StartConnectBody(connect: connect, data: data)
                            .connectSheets(connect: connect, sheet: data.sheet, error: data.sheetError, busy: data.busy, plans: nil)
                    } else {
                        ProgressView()
                    }
                    back
                }
            }
        }
        .task(id: app.state?.changes) {
            let model = connect ?? ConnectModel(app: app, start: true)
            connect = model
            await model.reload()
        }
    }

    private var back: some View {
        Button("Back") { Task { await app.runState("connect_start_open", ["on": false]) } }
            .buttonStyle(.link)
            .font(.callout)
    }

    /// Signed in, nothing to download or open, and the account lists no vault.
    static func noVault(_ data: StartConnectData) -> Bool {
        data.store == nil && data.sheet == nil && data.account.kind == "open" && data.stores?.list?.isEmpty == true
    }
}

private struct StartConnectBody: View {
    let connect: ConnectModel
    let data: StartConnectData

    var body: some View {
        if let store = data.store {
            VStack(alignment: .leading, spacing: 12) {
                StoreJoinView(connect: connect, store: store, error: data.storeError, cancel: {
                    Task { await connect.run("connect_store_cancel") }
                })
            }
        } else {
            account
            if let error = data.storeError {
                Text(error).font(.callout).foregroundStyle(.secondary).multilineTextAlignment(.center)
            }
        }
    }

    @ViewBuilder
    private var account: some View {
        let account = data.account
        switch account.kind {
        case "join":
            VStack(spacing: 12) {
                Text("This Mac is not in an Apassy Connect account yet.")
                    .multilineTextAlignment(.center)
                Button {
                    Task { await connect.act("add_this_mac") }
                } label: {
                    Text("Add This Mac…").frame(width: 260)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                Text("No other device? Make a vault on this Mac, then recover the account in Settings › Connect.")
                    .font(.callout).foregroundStyle(.secondary).multilineTextAlignment(.center)
                if let error = account.error {
                    Text(error).font(.callout).foregroundStyle(.red).multilineTextAlignment(.center)
                }
            }
        case "opening":
            HStack(spacing: 8) {
                ProgressView().controlSize(.small)
                Text("Apassy signs in to Apassy Connect…").foregroundStyle(.secondary)
            }
        case "signed_out":
            VStack(spacing: 10) {
                Text("Sign in to Apassy Connect to see the vaults of your account.")
                    .multilineTextAlignment(.center)
                if let note = account.note {
                    Text(note).font(.callout).foregroundStyle(.red).multilineTextAlignment(.center)
                }
                Button("Sign In…") { Task { await connect.act("sign_in") } }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
            }
        case "open":
            stores
        default:
            Text(account.note ?? "").foregroundStyle(.secondary).multilineTextAlignment(.center)
        }
    }

    @ViewBuilder
    private var stores: some View {
        if let list = data.stores?.list {
            // An empty list is the empty state of `StartConnectView`.
            if !list.isEmpty {
                Form {
                    Section("Vaults in Apassy Connect") {
                        ForEach(list) { store in
                            LabeledContent {
                                Button("Use This Vault…") {
                                    Task { await connect.run("connect_store_use", ["team_id": .string(store.teamId)]) }
                                }
                            } label: {
                                Label {
                                    Text(store.name)
                                    Text(store.shared ? "Shared vault" : "Your vault")
                                } icon: {
                                    Image(systemName: store.shared ? "person.2" : "lock.rectangle")
                                }
                            }
                        }
                    }
                }
                .formStyle(.grouped)
                .scrollDisabled(true)
                .frame(height: CGFloat(80 + 44 * list.count))
            }
        } else if let error = data.stores?.error {
            VStack(spacing: 10) {
                Text(error).foregroundStyle(.red).multilineTextAlignment(.center)
                Button("Try Again") { Task { await connect.run("connect_stores_again") } }
            }
        } else {
            HStack(spacing: 8) {
                ProgressView().controlSize(.small)
                Text("Apassy asks Apassy Connect for your vaults…").foregroundStyle(.secondary)
            }
        }
    }
}
