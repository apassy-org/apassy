import ApassyVaultKit
import SwiftUI

/// The vaults of this iPhone: which open ones the library lists, and Unlock or Lock for each. A tap
/// on a name filters only: it opens, closes, and activates nothing.
struct R9VaultPicker: View {
    @Environment(VaultModel.self) private var vault
    @Environment(VaultUI.self) private var ui
    @Environment(RootModel.self) private var root
    @Environment(\.dismiss) private var dismiss
    /// The vault whose Face ID or passphrase check runs.
    @State private var opening: String?
    @State private var failure: String?
    @State private var asksPassphrase: [VaultEntry] = []
    @State private var showsAccess = false
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        NavigationStack(path: $asksPassphrase) {
            R9Form {
                Section {
                    if vault.openVaults.count > 1 { allRow }
                    ForEach(vault.vaults) { entry in
                        row(entry)
                    }
                } footer: {
                    if let failure {
                        Label(failure, systemImage: "exclamationmark.circle.fill")
                            .foregroundStyle(R9.bad)
                    }
                }
                Section {
                    Button {
                        showsAccess = true
                    } label: {
                        Label {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Who has access")
                                Text(accessVault?.name ?? "Choose vault").font(.subheadline).foregroundStyle(R9.mut)
                            }
                        } icon: {
                            Image(systemName: "person.2")
                        }
                    }
                    .accessibilityIdentifier("vault.access")
                    Button("Add another vault", systemImage: "plus") {
                        ui.sheet = nil
                        root.addVault()
                    }
                    .accessibilityIdentifier("vault.addAnother")
                    SettingsNote("Adding a vault locks the open ones, also if you cancel.")
                    Button(vault.openVaults.count > 1 ? "Lock all vaults" : "Lock now", systemImage: "lock") {
                        ui.sheet = nil
                        Task { await vault.lock() }
                    }
                    .accessibilityIdentifier("vault.lockAll")
                }
                .foregroundStyle(R9.fg)
            }
            .environment(\.defaultMinListRowHeight, R9.rowHeight)
            .navigationTitle("Vaults")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
            .navigationDestination(for: VaultEntry.self) { entry in
                R9VaultPassphraseView(entry: entry) { asksPassphrase = [] }
            }
        }
        .sheet(isPresented: $showsAccess) {
            R9VaultDestination(title: "Who has access", vaultID: accessVault?.id) {
                R9SharingView(vault: vault, target: .vault)
            }
            .demoBanner(root)
            .environment(vault)
            .r9Sheet()
        }
        // Lock is below the vaults: with many of them, or with large text, half a screen hides it.
        .presentationDetents(vault.vaults.count > 2 || typeSize.isAccessibilitySize ? [.large] : [.medium, .large])
        .presentationDragIndicator(.visible)
    }

    /// The only vault that the library lists; nil: the owner chooses one of them.
    private var accessVault: LibraryVault? {
        let listed = vault.library.vaults
        return listed.count == 1 ? listed[0] : nil
    }

    private var allRow: some View {
        Button {
            show(.all)
        } label: {
            R9VaultRowLabel(
                name: "All unlocked", detail: "\(vault.openVaults.count) vaults", symbol: "square.stack",
                isSelected: vault.vaultFilter == .all)
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(vault.vaultFilter == .all ? .isSelected : [])
        .accessibilityIdentifier("vault.select.all")
    }

    private func row(_ entry: VaultEntry) -> some View {
        let isOpen = vault.isVaultOpen(entry.id)
        let isSelected = isOpen && vault.library.onlyVaultID == entry.id
        let layout =
            typeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: 8)) : AnyLayout(HStackLayout(spacing: 12))
        return layout {
            Button {
                if isOpen { show(.vault(entry.id)) } else { unlock(entry) }
            } label: {
                R9VaultRowLabel(
                    name: entry.name, detail: isOpen ? "Unlocked" : "Locked", symbol: "lock",
                    dot: isOpen ? vault.vaults.firstIndex { $0.id == entry.id } : nil, isSelected: isSelected)
            }
            .buttonStyle(.plain)
            .accessibilityHint(isOpen ? "Shows only this vault" : "Unlocks this vault")
            .accessibilityAddTraits(isSelected ? .isSelected : [])
            .accessibilityIdentifier("vault.select.\(entry.id)")
            control(entry, isOpen: isOpen)
        }
        .disabled(opening != nil)
    }

    /// Unlock, or Lock of this vault alone. The vault of the lock screen closes with all others only.
    @ViewBuilder
    private func control(_ entry: VaultEntry, isOpen: Bool) -> some View {
        if opening == entry.id {
            ProgressView().accessibilityLabel("Unlocking \(entry.name)")
        } else if !isOpen {
            Button("Unlock") { unlock(entry) }
                .buttonStyle(R9SmallButtonStyle())
                .accessibilityLabel("Unlock \(entry.name)")
                .accessibilityIdentifier("vault.unlock.\(entry.id)")
        } else if vault.canCloseVault(entry.id) {
            Button("Lock") { Task { await vault.closeVault(entry.id) } }
                .buttonStyle(R9SmallButtonStyle())
                .accessibilityLabel("Lock \(entry.name)")
                .accessibilityIdentifier("vault.lock.\(entry.id)")
        }
    }

    private func show(_ filter: VaultFilter) {
        vault.vaultFilter = filter
        dismiss()
    }

    private func unlock(_ entry: VaultEntry) {
        guard opening == nil else { return }
        opening = entry.id
        failure = nil
        Task {
            let result = await vault.openVault(entry.id)
            opening = nil
            switch result {
            case .opened, .cancelled: break
            case .needsPassphrase: asksPassphrase = [entry]
            case .failed(let message):
                failure = message
                AccessibilityNotification.Announcement(message).post()
            }
        }
    }
}

/// The name and the state of a vault, with a checkmark on the chosen one.
private struct R9VaultRowLabel: View {
    let name: String
    let detail: String
    let symbol: String
    /// The color of an open vault; nil: the symbol.
    var dot: Int?
    let isSelected: Bool

    var body: some View {
        HStack(spacing: R9RowIcon.spacing) {
            if let dot {
                R9VaultDot(index: dot).frame(minWidth: 18)
            } else {
                R9RowIcon(symbol)
            }
            VStack(alignment: .leading, spacing: 2) {
                Text(name).foregroundStyle(R9.fg)
                Text(detail).font(.subheadline).foregroundStyle(R9.mut)
            }
            Spacer(minLength: 4)
            if isSelected {
                Image(systemName: "checkmark")
                    .font(.body.weight(.semibold))
                    .foregroundStyle(R9.link)
                    .accessibilityHidden(true)
            }
        }
        .contentShape(.rect)
        .accessibilityElement(children: .combine)
    }
}

/// The passphrase of one more vault. The others stay open.
private struct R9VaultPassphraseView: View {
    let entry: VaultEntry
    let onOpened: () -> Void
    @Environment(VaultModel.self) private var vault
    @Environment(\.scenePhase) private var scenePhase
    @State private var passphrase = ""
    @State private var isOpening = false
    @State private var failure: String?
    @FocusState private var focused: Bool

    var body: some View {
        R9Form {
            Section {
                SecureField("Passphrase", text: $passphrase)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .submitLabel(.go)
                    .focused($focused)
                    .onSubmit(unlock)
                    .disabled(isOpening)
            } footer: {
                if let failure {
                    Label(failure, systemImage: "exclamationmark.circle.fill").foregroundStyle(R9.bad)
                } else {
                    Text("Type the passphrase of “\(entry.name)”. The other vaults stay unlocked.")
                }
            }
        }
        .navigationTitle("Unlock \(entry.name)")
        .navigationBarTitleDisplayMode(.inline)
        .r9Footer {
            Button(action: unlock) {
                if isOpening {
                    ProgressView().tint(.white).accessibilityLabel("Unlocking")
                } else {
                    Text("Unlock")
                }
            }
            .buttonStyle(R9PrimaryButtonStyle())
            .disabled(isOpening || passphrase.isEmpty)
        }
        .onAppear { focused = true }
        .onDisappear { passphrase = "" }
        .onChange(of: scenePhase) { _, phase in
            if phase == .background { passphrase = "" }
        }
    }

    private func unlock() {
        let typed = passphrase
        guard !typed.isEmpty, !isOpening else { return }
        passphrase = ""
        failure = nil
        isOpening = true
        Task {
            let result = await vault.openVault(entry.id, passphrase: typed)
            isOpening = false
            switch result {
            case .opened:
                onOpened()
                return
            case .cancelled: break
            case .needsPassphrase: failure = "Type the passphrase of this vault."
            case .failed(let message): failure = message
            }
            if let failure { AccessibilityNotification.Announcement(failure).post() }
            focused = true
        }
    }
}
