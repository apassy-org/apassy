import ApassyMacKit
import SwiftUI

struct Sidebar: View {
    let model: SessionModel
    @State private var showVaults = false

    private static let categories: [CredentialKind] = [.login, .apiKey, .sshKey, .database, .custom]

    static func categoryTitle(_ kind: CredentialKind?) -> String {
        switch kind {
        case nil: "All credentials"
        case .login: "Logins"
        case .apiKey: "API keys"
        case .sshKey: "SSH keys"
        case .database: "Databases"
        case .custom: "Other"
        }
    }

    private var category: Binding<String?> {
        Binding {
            model.kind?.rawValue ?? "all"
        } set: { value in
            guard model.session?.state == .unlocked else { return }
            model.kind = value.flatMap(CredentialKind.init(rawValue:))
        }
    }

    var body: some View {
        List(selection: category) {
            if let session = model.session, let vault = session.vault {
                Button { showVaults.toggle() } label: {
                    VaultHeader(name: vault.name, state: session.state)
                }
                .buttonStyle(.plain)
                .help("Switch vault")
                .disabled(model.isWorking || session.state == .unknown)
                .popover(isPresented: $showVaults) {
                    VaultSwitcher(vaults: model.vaults, session: session) { path in
                        showVaults = false
                        Task { await model.open(path: path) }
                    }
                }
            }
            Group {
                categoryLabel(nil).tag("all")
                ForEach(Self.categories, id: \.self) { kind in
                    categoryLabel(kind).tag(kind.rawValue)
                }
            }
            .disabled(model.session?.state != .unlocked || model.isWorking)
        }
        .listStyle(.sidebar)
    }

    private func categoryLabel(_ kind: CredentialKind?) -> some View {
        Label {
            Text(Self.categoryTitle(kind))
        } icon: {
            Icon(name: kind?.icon ?? "layout-grid")
        }
    }
}

struct VaultHeader: View {
    let name: String
    let state: Session.State

    private var status: String {
        switch state {
        case .locked: "Locked"
        case .unlocked: "Unlocked"
        case .unknown, .noVault: "Status unavailable"
        }
    }

    var body: some View {
        HStack(spacing: DS.s2) {
            Tile(icon: "shield-check", size: DS.s6)
            VStack(alignment: .leading, spacing: 0) {
                Text(name).font(.system(size: 13, weight: .semibold)).lineLimit(1)
                Text(status).font(.callout).foregroundStyle(.secondary)
            }
            Spacer()
            Icon(name: "chevrons-up-down", size: DS.signifier).foregroundStyle(.secondary)
        }
        .opacity(state == .locked ? 0.55 : 1)
        .padding(.vertical, DS.s0_5)
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
    }
}

#if DEBUG
#Preview("Sidebar · Light") {
    FixturePreview { Sidebar(model: $0) }
        .frame(width: DS.sidebar, height: 300)
        .preferredColorScheme(.light)
}

#Preview("Sidebar · Dark") {
    FixturePreview { Sidebar(model: $0) }
        .frame(width: DS.sidebar, height: 300)
        .preferredColorScheme(.dark)
}

#Preview("Vault header · Light") {
    FixturePreview { model in
        if let vault = model.session?.vault { VaultHeader(name: vault.name, state: .unlocked) }
    }
    .frame(width: DS.sidebar)
    .padding()
    .preferredColorScheme(.light)
}

#Preview("Vault header · Dark") {
    FixturePreview(state: .locked) { model in
        if let vault = model.session?.vault { VaultHeader(name: vault.name, state: .locked) }
    }
    .frame(width: DS.sidebar)
    .padding()
    .preferredColorScheme(.dark)
}
#endif
