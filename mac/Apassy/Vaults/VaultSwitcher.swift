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
    let open: (String) -> Void
    @Environment(\.dismiss) private var dismiss
    @Environment(DevicesModel.self) private var devices: DevicesModel?
    @State private var fileError: String?

    init(
        vaults: [VaultRef], session: Session,
        newVault: (() -> Void)? = nil, openFile: ((String) async -> Void)? = nil,
        waiting: Int = 0, open: @escaping (String) -> Void
    ) {
        self.vaults = vaults
        self.session = session
        self.newVault = newVault
        self.openFile = openFile
        self.waiting = waiting
        self.open = open
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: DS.s0_5) {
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
                if let fileError {
                    DeviceFeedback(text: fileError).padding(.horizontal, DS.s2)
                }
                if let name = session.vault?.name,
                   let notice = VaultSwitchNotice.message(name: name, state: session.state, waiting: waiting) {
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

    private func vaultRow(_ vault: VaultRef) -> some View {
        let locked = !vault.current || session.state == .locked
        return MenuRow {
            if vault.current {
                dismiss()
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
        if let opener = devices?.openVault, opener.isAvailable {
            do {
                _ = try await opener.openLocalFile(url)
                dismiss()
            } catch {
                fileError = (error as? DevicesFailure).map { deviceDisplayText($0.message) }
                    ?? "Apassy could not open the vault file."
            }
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
