import AppKit
import ApassyMacKit
import SwiftUI
import UniformTypeIdentifiers

struct VaultSwitcher: View {
    let vaults: [VaultRef]
    let session: Session
    let newVault: (() -> Void)?
    let openFile: ((String) async -> Void)?
    let waiting: Int
    /// Offers to unlock more vaults beside the active one. Nil: the switcher only switches.
    let multiVault: MultiVaultModel?
    /// Shows one vault in the list, by `VaultStatus.id`, or all of them with nil. It changes no vault.
    let show: ((String?) -> Void)?
    let open: (String) -> Void
    /// The locked vault that shows its passphrase field.
    @State private var unlockTarget: String?
    @Environment(\.dismiss) private var dismiss
    @Environment(DevicesModel.self) private var devices: DevicesModel?
    @Environment(\.openVaultFile) private var openVaultFile

    init(
        vaults: [VaultRef], session: Session,
        newVault: (() -> Void)? = nil, openFile: ((String) async -> Void)? = nil,
        waiting: Int = 0, multiVault: MultiVaultModel? = nil, show: ((String?) -> Void)? = nil,
        open: @escaping (String) -> Void
    ) {
        self.vaults = vaults
        self.session = session
        self.newVault = newVault
        self.openFile = openFile
        self.waiting = waiting
        self.multiVault = multiVault
        self.show = show
        self.open = open
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: DS.s0_5) {
                filterRows
                ForEach(vaults) { vault in vaultRow(vault) }
                if newVault != nil || openFile != nil {
                    Divider().padding(.vertical, DS.s1).padding(.horizontal, DS.s2)
                }
                if let newVault {
                    actionRow("New Vault…", icon: "plus", action: newVault)
                }
                if let openFile {
                    actionRow("Open Vault File…", icon: "folder-open") {
                        Task { await pickVaultFile(openFile) }
                    }
                }
                if let opener = devices?.openVault, opener.isAvailable {
                    actionRow("\(openVaultTitle)…", icon: "download") {
                        dismiss()
                        opener.presentOpenVault(file: nil)
                    }
                }
                if let notice {
                    Text(notice)
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, DS.s2)
                        .padding(.vertical, DS.s1_5)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .padding(DS.s2)
        }
        .defaultScrollAnchor(.top)
        .fixedSize(horizontal: false, vertical: true)
        .frame(width: DS.switcher)
        .frame(maxHeight: 360)
    }

    private var notice: String? {
        guard let name = session.vault?.name else { return nil }
        if session.state == .unlocked, multiVault?.additionalVaults.isEmpty == false {
            let text = "Agents use only the active vault. All vaults stay open when you switch to an unlocked one. "
                + "A switch to a locked vault locks every vault."
            return waiting > 0 ? "\(text) Each switch denies the waiting requests of \(name)." : text
        }
        return VaultSwitchNotice.message(name: name, state: session.state, waiting: waiting)
    }

    /// The state of a vault in the combined list. Nil while that list is off or the session is locked.
    private func combinedStatus(_ vault: VaultRef) -> VaultStatus? {
        guard session.state == .unlocked else { return nil }
        return multiVault?.vaults.first { $0.path == vault.path }
    }

    /// What the list shows. The active vault does not change.
    @ViewBuilder private var filterRows: some View {
        if session.state == .unlocked, let multiVault, let show, multiVault.unlockedVaults.count > 1 {
            title("Show in the list")
            filterRow("All Vaults", isShown: multiVault.filter.vault == nil) { show(nil) }
            ForEach(multiVault.unlockedVaults) { vault in
                filterRow(vault.name, isShown: multiVault.filter.vault == vault.id) { show(vault.id) }
            }
            Divider().padding(.vertical, DS.s1).padding(.horizontal, DS.s2)
            title("Active vault")
        }
    }

    private func title(_ text: String) -> some View {
        Text(text)
            .font(.callout)
            .foregroundStyle(.secondary)
            .padding(.horizontal, DS.s2)
            .accessibilityAddTraits(.isHeader)
    }

    private func filterRow(_ name: String, isShown: Bool, action: @escaping () -> Void) -> some View {
        MenuRow(action: action) {
            HStack(spacing: DS.s3) {
                Text(name).font(.system(size: 13)).lineLimit(1).truncationMode(.middle)
                Spacer()
                if isShown { Icon(name: "check").foregroundStyle(Color.accentColor) }
            }
        }
        .accessibilityLabel("Show \(name)")
        .accessibilityAddTraits(isShown ? .isSelected : [])
    }

    @ViewBuilder private func vaultRow(_ vault: VaultRef) -> some View {
        let status = combinedStatus(vault)
        HStack(spacing: DS.s1) {
            switchRow(
                vault, status: status,
                locked: vault.current ? session.state == .locked : status?.isUnlocked != true
            )
            if let multiVault, let status, !status.isActive {
                if status.isUnlocked {
                    Button("Lock") { Task { await multiVault.lock(status.id) } }
                        .accessibilityLabel("Lock \(vault.name)")
                } else if unlockTarget != status.id {
                    Button("Unlock…") { unlockTarget = status.id }
                        .disabled(multiVault.unlocking != nil)
                        .help("Show \(vault.name) together with the active vault")
                        .accessibilityLabel("Unlock \(vault.name)")
                }
            }
        }
        .controlSize(.small)
        if let multiVault, let status, !status.isUnlocked, unlockTarget == status.id {
            UnlockVaultForm(vault: status, model: multiVault) { unlockTarget = nil }
        }
    }

    private func switchRow(_ vault: VaultRef, status: VaultStatus?, locked: Bool) -> some View {
        MenuRow {
            if vault.current {
                dismiss()
            } else if let multiVault, let status, status.isUnlocked {
                // It needs no passphrase again, and the other vaults stay open.
                dismiss()
                Task { await multiVault.makeActive(status.id) }
            } else {
                open(vault.path)
            }
        } label: {
            HStack(spacing: DS.s3) {
                Tile(icon: "shield-check", size: 28)
                VStack(alignment: .leading, spacing: 0) {
                    Text(vault.name).font(.system(size: 13, weight: .medium))
                    Text(locked ? "Locked · on this Mac" : "Unlocked · on this Mac")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                if vault.current {
                    Icon(name: "check").foregroundStyle(Color.accentColor)
                }
                if locked {
                    Icon(name: "lock", size: DS.signifier).foregroundStyle(.secondary)
                }
            }
            .padding(.vertical, DS.s1)
        }
        .accessibilityLabel("\(vault.name), \(locked ? "Locked" : "Unlocked"), on this Mac")
        .accessibilityAddTraits(vault.current ? .isSelected : [])
    }

    private func actionRow(_ title: String, icon: String, action: @escaping () -> Void) -> some View {
        MenuRow(action: action) {
            HStack(spacing: DS.s3) {
                Icon(name: icon).frame(width: 28)
                Text(title)
            }
        }
    }

    private func pickVaultFile(_ open: (String) async -> Void) async {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = VaultFileTypes.all
        panel.allowsOtherFileTypes = false
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        guard await panel.begin() == .OK, let url = panel.url else { return }
        if let openVaultFile {
            // The session model opens the file; a synced copy goes to the sheet.
            dismiss()
            await openVaultFile(url)
            return
        }
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        await open(url.path)
    }
}

#if DEBUG
#Preview("Vault switcher · Light") {
    FixturePreview { model in
        if let session = model.session {
            VaultSwitcher(
                vaults: model.vaults, session: session, newVault: {},
                openFile: { await model.open(path: $0) }, waiting: 1
            ) { path in
                Task { await model.open(path: path) }
            }
        }
    }
    .preferredColorScheme(.light)
}

#Preview("Vault switcher · Dark") {
    FixturePreview(state: .locked) { model in
        if let session = model.session {
            VaultSwitcher(
                vaults: model.vaults, session: session, newVault: {},
                openFile: { await model.open(path: $0) }, waiting: 1
            ) { path in
                Task { await model.open(path: path) }
            }
        }
    }
    .preferredColorScheme(.dark)
}
#endif
