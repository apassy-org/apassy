import ApassyVaultKit
import SwiftUI

/// Settings > Manage vault: which vault it is, one more vault, who has access, duplicates, and the
/// removal from this iPhone.
struct ManageVaultView: View {
    /// Closes the Settings sheet (`dismiss` here would only go back to the root).
    let close: DismissAction
    @Environment(RootModel.self) private var root
    @State private var question: Question?
    /// Beside `question`, whose title stays while the alert goes away.
    @State private var asks = false
    @State private var sheet: Sheet?
    @State private var isWorking = false

    /// The one question that shows. It keeps the loss that the owner read, and the removal accepts only it.
    private enum Question {
        case remove(VaultEntry, RemovalLoss, effect: String)
        /// The service did not answer.
        case force(VaultEntry, reason: String)
        case failed(String)
    }

    private enum Sheet: Identifiable {
        case copy(ICloudCopyModel)
        case access

        var id: Bool { if case .copy = self { true } else { false } }
    }

    var body: some View {
        // The form stays while its rows change, so a question or a sheet on it never loses its place.
        R9Form {
            if let vault, let entry = vault.vault { rows(vault, entry) } else { noVault }
        }
        .navigationTitle("Manage vault")
        .navigationBarTitleDisplayMode(.inline)
        .alert(
            title, isPresented: $asks, presenting: question, actions: { buttons($0) }, message: { message($0) })
        .sheet(item: $sheet) { sheet in
            switch sheet {
            case .copy(let model): ICloudCopySheet(model: model) { self.sheet = nil }
            case .access:
                if let vault { R9SharingView(vault: vault, target: .vault).demoBanner(root).environment(vault).r9Sheet() }
            }
        }
    }

    private var vault: VaultModel? {
        root.vault.flatMap { $0.hasVault && $0.isUnlocked ? $0 : nil }
    }

    private var noVault: some View {
        Section {
            Text("No vault is on this iPhone. Create one, or add yours, to see your logins and keys here.")
            Button("Add a vault") { addVault() }
        }
    }

    @ViewBuilder
    private func rows(_ vault: VaultModel, _ entry: VaultEntry) -> some View {
        Section {
            SettingsVaultRow(vault: vault, close: close)
            Button("Add another vault") { addVault() }
            SettingsNote("Adding a vault locks the open ones, also if you cancel.")
            Button("Who has access") { sheet = .access }
                .accessibilityIdentifier("manage.access")
            NavigationLink("Find duplicates") { DuplicatesView(vault: vault) }
        }
        Section {
            if isOnlyCopy(entry) {
                Button("Save to iCloud Drive first") { sheet = .copy(ICloudCopyModel(vault: vault, entry: entry)) }
                    .accessibilityIdentifier("manage.saveFirst")
            }
            Button(isOnlyCopy(entry) ? "Delete only copy" : "Remove from this iPhone", role: .destructive) {
                if root.isDemo {
                    root.showNotAvailableInDemo()
                } else {
                    ask(.remove(entry, vault.removalLoss, effect: effect(vault, entry)))
                }
            }
            .disabled(isWorking)
            .accessibilityIdentifier("manage.remove")
        } footer: {
            Text(verbatim: root.isDemo ? "Not available in the demo." : effect(vault, entry))
        }
    }

    /// The demo removes nothing, so it warns of no loss.
    private func isOnlyCopy(_ entry: VaultEntry) -> Bool { entry.isOnlyCopy && !root.isDemo }

    private func effect(_ vault: VaultModel, _ entry: VaultEntry) -> String {
        vault.removalLoss.effect(of: entry, state: vault.syncStatus?.state)
    }

    // MARK: The question

    private var title: String {
        switch question {
        case .remove(let entry, let loss, _)?: loss.title(name: entry.name)
        case .force(let entry, _)?: "“\(entry.name)” was not removed"
        case .failed?, nil: "Apassy could not finish"
        }
    }

    @ViewBuilder
    private func buttons(_ question: Question) -> some View {
        switch question {
        case .remove(let entry, let loss, _):
            if loss == .onlyCopy, let vault {
                // Only a save: the owner comes back here, and nothing is deleted after it.
                Button("Save to iCloud Drive first") { sheet = .copy(ICloudCopyModel(vault: vault, entry: entry)) }
            }
            Button(loss.button, role: .destructive) { remove(entry, accepting: loss) }
            Button("Cancel", role: .cancel) {}
        case .force(let entry, _):
            Button("Remove anyway", role: .destructive) { remove(entry, force: true) }
            Button("Cancel", role: .cancel) {}
        case .failed:
            Button("OK", role: .cancel) {}
        }
    }

    private func message(_ question: Question) -> some View {
        switch question {
        case .remove(_, _, let effect): Text(verbatim: effect)
        case .force(let entry, let reason): Text(verbatim: "\(reason) \(RemovalLoss.forcedEffect(of: entry))")
        case .failed(let reason): Text(verbatim: reason)
        }
    }

    // MARK: Actions

    private func ask(_ next: Question) {
        question = next
        asks = true
    }

    private func addVault() {
        close()
        root.addVault()
    }

    private func remove(_ entry: VaultEntry, force: Bool = false, accepting: RemovalLoss = .nothing) {
        // The question named this vault: never remove another one.
        guard let vault, vault.vault?.id == entry.id else { return }
        isWorking = true
        Task {
            defer { isWorking = false }
            do {
                try await vault.removeVault(force: force, accepting: accepting)
                close()
                root.didRemoveVault()
            } catch let error as VaultError where !force && (error.code == .relayUnreachable || error.code == .locked) {
                ask(.force(entry, reason: error.message))
            } catch let error as VaultError where error.code == .cancelled {
                // The owner did not confirm: nothing happened.
            } catch {
                ask(.failed(error.localizedDescription))
            }
        }
    }
}

/// "Save to iCloud Drive" over a page of Settings.
struct ICloudCopySheet: View {
    let model: ICloudCopyModel
    let close: () -> Void

    var body: some View {
        ICloudCopyView(model: model, done: "Done", skip: "Cancel", close: close)
            .interactiveDismissDisabled(model.isWorking)
            .r9Sheet()
    }
}

extension ICloudCopyModel {
    /// The first iCloud file of `entry`, the open vault of `vault`.
    convenience init(vault: VaultModel, entry: VaultEntry) {
        self.init(
            save: { [vault] in
                guard vault.vault?.id == entry.id else { throw VaultError(.wrongVault, "Another vault is active now. Try again.") }
                try await vault.saveToICloudDrive(folder: $0, passphrase: $1)
            },
            hasUnfinished: { [vault] in await vault.service.hasUnfinishedICloudSave(vaultID: entry.id) })
    }
}
