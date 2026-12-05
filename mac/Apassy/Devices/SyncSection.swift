import ApassyMacKit
import SwiftUI

struct SyncSection: View {
    @Environment(DevicesModel.self) private var model: DevicesModel?
    @Environment(SettingsModel.self) private var settings: SettingsModel?
    @State private var entry: VaultSyncRow?

    var body: some View {
        if let model {
            Section("Sync") {
                if let snapshot = model.sync {
                    if snapshot.vaults.isEmpty {
                        Text("No vaults")
                            .foregroundStyle(.secondary)
                    }
                    ForEach(snapshot.vaults) { row in
                        syncRow(row, model: model)
                    }
                } else if model.syncFailure == nil {
                    ProgressView().controlSize(.small)
                }
                if let failure = model.syncFailure, entry == nil {
                    DeviceFeedback(text: failure.message)
                    if model.sync == nil {
                        Button("Try Again") {
                            model.clearSyncFeedback()
                            Task { await model.loadSync() }
                        }
                    }
                }
            }
            .task { await model.showSync() }
            .onDisappear {
                model.hideSync()
                entry = nil
            }
            .onChange(of: settings?.snapshot?.vault?.name) { _, name in
                if entry?.name != name { entry = nil }
            }
            .sheet(item: $entry) { row in
                syncPassphrase(row, model: model)
            }
        }
    }

    private func syncRow(_ row: VaultSyncRow, model: DevicesModel) -> some View {
        LabeledContent {
            VStack(alignment: .trailing, spacing: DS.s2) {
                Tag(text: row.tag)
                if row.status == .needsPassphrase, settings?.snapshot?.vault?.name == row.name {
                    Button("Enter Passphrase…") {
                        model.clearSyncFeedback()
                        entry = row
                    }
                    .disabled(model.syncAction != nil)
                }
                if row.canSyncNow {
                    Button("Sync Now") { Task { await model.syncNow(row.id) } }
                        .disabled(model.syncAction != nil)
                }
            }
        } label: {
            Text(row.name)
            if let place = row.place { Text(place) }
            Text(row.text)
            if let at = row.at {
                let date = Date(timeIntervalSince1970: Double(at)).formatted(date: .abbreviated, time: .shortened)
                Text("Last sync \(date)")
            }
        }
    }

    private func syncPassphrase(_ row: VaultSyncRow, model: DevicesModel) -> some View {
        VStack(alignment: .leading, spacing: DS.s3) {
            Text("Enter the new sync passphrase").font(.headline)
            Text("Use the new passphrase for the sync copy of \(row.name).")
                .font(.callout).foregroundStyle(.secondary)
            PassphraseRow(
                action: "Use Passphrase", error: model.syncFailure?.message, isWorking: model.syncAction != nil,
                submit: { secret in
                    Task {
                        if await model.syncPassphrase(row.id, passphrase: secret) {
                            entry = nil
                        }
                    }
                },
                cancel: {
                    model.clearSyncFeedback()
                    entry = nil
                }
            )
        }
        .padding(DS.s5)
        .frame(width: DS.sheet)
        .interactiveDismissDisabled(model.syncAction != nil)
    }
}

#if DEBUG
#Preview("Sync · Light") {
    SyncPreview().preferredColorScheme(.light)
}

#Preview("Sync · Dark") {
    SyncPreview().preferredColorScheme(.dark)
}

private struct SyncPreview: View {
    @State private var model = DevicesModel.preview()
    @State private var settings = SettingsModel(core: MacCore(transport: FakeTransport(state: .unlocked)))

    var body: some View {
        Form { SyncSection() }
            .formStyle(.grouped)
            .environment(model)
            .environment(settings)
            .task { await settings.load() }
            .frame(width: 490, height: 330)
    }
}
#endif
