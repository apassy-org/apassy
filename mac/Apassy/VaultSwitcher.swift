import ApassyMacKit
import SwiftUI

struct VaultSwitcher: View {
    let vaults: [VaultRef]
    let session: Session
    let open: (String) -> Void
    @State private var hoveredPath: String?

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: DS.s0_5) {
                ForEach(vaults) { vault in
                    vaultRow(vault)
                }
                if session.state == .unlocked, let name = session.vault?.name, vaults.count > 1 {
                    Text("If you switch vaults, Apassy locks \(name).")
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
        return Button {
            open(vault.path)
        } label: {
            HStack(spacing: DS.s3) {
                Tile(icon: "shield-check")
                VStack(alignment: .leading, spacing: 0) {
                    Text(vault.name).font(.system(size: 13, weight: .medium))
                    Text(locked ? "Locked · on this Mac" : "Unlocked · on this Mac")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                if vault.current {
                    Icon(name: "check").foregroundStyle(Color.accentColor)
                } else {
                    Icon(name: "lock", size: DS.signifier).foregroundStyle(.secondary)
                }
            }
            .padding(.vertical, DS.s1)
            .padding(.horizontal, DS.s2)
            .frame(maxWidth: .infinity, minHeight: 28, alignment: .leading)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .background {
            if hoveredPath == vault.path {
                RoundedRectangle(cornerRadius: DS.rLg, style: .continuous).fill(.quaternary)
            }
        }
        .onHover { hovering in
            if hovering { hoveredPath = vault.path }
            else if hoveredPath == vault.path { hoveredPath = nil }
        }
        .accessibilityAddTraits(vault.current ? .isSelected : [])
    }
}

#if DEBUG
#Preview("Vault switcher · Light") {
    FixturePreview { model in
        if let session = model.session {
            VaultSwitcher(vaults: model.vaults, session: session) { path in
                Task { await model.open(path: path) }
            }
        }
    }
    .preferredColorScheme(.light)
}

#Preview("Vault switcher · Dark") {
    FixturePreview { model in
        if let session = model.session {
            VaultSwitcher(vaults: model.vaults, session: session) { path in
                Task { await model.open(path: path) }
            }
        }
    }
    .preferredColorScheme(.dark)
}
#endif
