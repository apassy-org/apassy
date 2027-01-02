import ApassyVaultKit
import SwiftUI
import UniformTypeIdentifiers

/// Settings > Sync and backup: where the encrypted copy of the vault is, its state, and what solves a
/// problem, right below that state.
struct SyncSettingsView: View {
    /// Closes the Settings sheet (`dismiss` here would only go back to the root).
    let close: DismissAction
    @Environment(RootModel.self) private var root
    /// The one thing over this page. All of them hang on the form, which stays while its rows change, so
    /// each one opens over Settings and its Cancel comes back here.
    @State private var presented: Presented?
    @State private var reconnect: ICloudReconnectModel?
    @State private var newPassphrase = ""
    @State private var problem: String?
    @State private var isWorking = false

    private enum Presented {
        /// The file picker of iOS, for the vault file in iCloud Drive.
        case file
        /// "Save to iCloud Drive": the passphrase, then a folder.
        case copy(ICloudCopyModel)
        /// Take the synced copy and lose the changes that are not in it.
        case syncedCopy
    }

    var body: some View {
        R9Form {
            if let vault, let entry = vault.vault {
                rows(vault, entry)
            } else {
                Section { Text("No vault is open on this iPhone.").foregroundStyle(R9.mut) }
            }
        }
        .navigationTitle("Sync and backup")
        .navigationBarTitleDisplayMode(.inline)
        .sheet(isPresented: shows { if case .copy = $0 { true } else { false } }) {
            if case .copy(let model) = presented {
                ICloudCopySheet(model: model) { presented = nil }
            }
        }
        .fileImporter(
            isPresented: shows { if case .file = $0 { true } else { false } },
            allowedContentTypes: [UTType(exportedAs: "com.wydrox.apassy.vault", conformingTo: .data)]
        ) { result in
            if case .success(let url) = result { connect(to: url) }
        }
        .alert("\(texts.use)?", isPresented: shows { if case .syncedCopy = $0 { true } else { false } }) {
            Button(texts.use, role: .destructive) { work { try await $0.useRelayCopy() } }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text(verbatim: texts.loss)
        }
        .onDisappear { newPassphrase = "" }
    }

    private var vault: VaultModel? {
        root.vault.flatMap { $0.hasVault && $0.isUnlocked ? $0 : nil }
    }

    private var texts: SyncCopyText { SyncCopyText(managed: vault?.vault?.isConnect == true) }

    /// Shown while `presented` is the case of `matches`. Its end never closes another one.
    private func shows(_ matches: @escaping (Presented) -> Bool) -> Binding<Bool> {
        Binding(
            get: { presented.map(matches) ?? false },
            set: { if !$0, let now = presented, matches(now) { presented = nil } })
    }

    // MARK: Rows

    @ViewBuilder
    private func rows(_ vault: VaultModel, _ entry: VaultEntry) -> some View {
        Section {
            SettingsVaultRow(vault: vault, close: close)
            if entry.syncs {
                service(entry)
                status(vault)
            } else {
                Text("This vault is only on this iPhone.").foregroundStyle(R9.mut)
                if entry.isOnlyCopy, !root.isDemo {
                    Button("Save to iCloud Drive") {
                        presented = .copy(ICloudCopyModel(vault: vault, entry: entry))
                    }
                    .accessibilityIdentifier("devices.saveToICloud")
                }
            }
        }
        if entry.syncs {
            solution(vault, entry)
            actions(vault, entry)
        }
    }

    @ViewBuilder
    private func service(_ entry: VaultEntry) -> some View {
        LabeledContent("Sync service", value: SettingsStatus.service(entry))
        if let detail = DeviceRoute.of(entry)?.detail { SettingsNote(detail) }
        if let notice = FreeRelayNotice.relaySyncLine(for: entry) { SettingsNote(notice) }
    }

    @ViewBuilder
    private func status(_ vault: VaultModel) -> some View {
        let look = SyncStatusLook.of(vault.syncStatus?.state)
        LabeledContent("Sync status") {
            Text(verbatim: vault.syncStatus?.message ?? "Checking")
                .multilineTextAlignment(.trailing)
                .foregroundStyle(look == .critical ? R9.bad : look == .attention ? R9.warn : R9.mut)
        }
        .accessibilityIdentifier("sync.status")
        if let status = vault.syncStatus {
            LabeledContent("Last successful sync") {
                if let date = VaultText.date(status.lastSyncAt) {
                    Text(date, format: .relative(presentation: .named))
                } else {
                    Text("Never")
                }
            }
        }
    }

    /// What the owner does about the state, directly below it.
    @ViewBuilder
    private func solution(_ vault: VaultModel, _ entry: VaultEntry) -> some View {
        switch (vault.syncStatus?.state, entry.isRelay) {
        case (.needsPassphrase?, _):
            Section {
                SecureField("New passphrase", text: $newPassphrase)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                Button("Use new passphrase") {
                    let typed = newPassphrase
                    newPassphrase = ""
                    work { try await $0.takeNewPassphrase(typed) }
                }
                .disabled(newPassphrase.isEmpty || isWorking)
                problemLine
            }
        case (.staleCopy?, true), (.forkedCopy?, true):
            Section {
                Text(vault.syncStatus?.state == .staleCopy ? texts.stale : texts.forked)
                Button(texts.use, role: .destructive) { presented = .syncedCopy }
                    .disabled(isWorking)
                    .accessibilityIdentifier("sync.useCopy")
                problemLine
            } footer: {
                Text(verbatim: texts.loss)
            }
        case (.removed?, _):
            Section {
                NavigationLink("Manage vault", value: SettingsView.Page.manage)
                    .accessibilityIdentifier("sync.manage")
            } footer: {
                Text("This vault does not sync any more. To sync it again, remove it here, then add it again.")
            }
        default:
            EmptyView()
        }
    }

    @ViewBuilder private var problemLine: some View {
        if let problem { SettingsNote(problem, color: R9.bad) }
    }

    @ViewBuilder
    private func actions(_ vault: VaultModel, _ entry: VaultEntry) -> some View {
        Section {
            Button {
                Task { await vault.syncNow() }
            } label: {
                HStack {
                    Text("Sync now")
                    if vault.isSyncing {
                        Spacer()
                        ProgressView()
                    }
                }
            }
            .disabled(vault.isSyncing)
            if entry.isRelay {
                NavigationLink("Team devices") { DevicesView(vault: vault) }
            }
            if entry.isICloud {
                Button("Select the iCloud file again") {
                    if reconnect == nil { reconnect = ICloudReconnectModel(service: vault.service, vaultID: entry.id) }
                    presented = .file
                }
                .disabled(reconnect?.isWorking == true)
                .accessibilityIdentifier("sync.selectFile")
                if let message = reconnect?.message {
                    SettingsNote(message, color: R9.bad)
                } else if SyncStatusLook.of(vault.syncStatus?.state).isProblem {
                    SettingsNote("Select the same .apassy file in iCloud Drive > Apassy.")
                }
            }
        } footer: {
            VStack(alignment: .leading, spacing: 8) {
                Text("The copy is encrypted. Deletions sync too: this is not a backup.")
                if entry.isICloud { Text("The iCloud file stays when you remove this vault from this iPhone.") }
            }
        }
    }

    // MARK: Actions

    private func connect(to url: URL) {
        guard let vault, let reconnect else { return }
        Task {
            vault.stopSync()
            if await reconnect.reconnect(url) { await vault.didJoin() }
            vault.startSync()
        }
    }

    private func work(_ action: @escaping @MainActor (VaultModel) async throws -> Void) {
        guard let vault else { return }
        isWorking = true
        Task {
            defer { isWorking = false }
            do {
                try await action(vault)
                problem = nil
            } catch {
                problem = error.localizedDescription
            }
        }
    }
}
