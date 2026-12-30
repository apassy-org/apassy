import ApassyVaultKit
import SwiftUI

/// No vault and no pairing yet: create a vault, add one, approve agent runs, or try the demo.
struct AppWelcomeView: View {
    @Environment(RootModel.self) private var root
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        PairingScreen {
            VStack(spacing: 24) {
                Image("CoverIcon")
                    .resizable()
                    .scaledToFit()
                    .frame(width: 88)
                    .clipShape(.rect(cornerRadius: 20, style: .continuous))
                    .accessibilityHidden(true)
                VStack(spacing: 12) {
                    Text("Apassy on your iPhone")
                        .font(.title.bold())
                        .foregroundStyle(R9.fg)
                        .accessibilityAddTraits(.isHeader)
                    Text(
                        "Your vault holds logins, API keys, SSH keys, and one-time passwords. Create one here, or sync the one on your Mac through iCloud for free, Apassy Connect, or your own server."
                    )
                    .foregroundStyle(R9.mut)
                }
                .multilineTextAlignment(.center)
                R9Card {
                    WelcomePoint(
                        symbol: "lock.iphone", text: "The vault is encrypted on this iPhone with your passphrase.")
                    divider
                    WelcomePoint(symbol: "key.fill", text: "Fill passwords in Safari and in apps with AutoFill.")
                }
                // Five buttons of very large text fill the screen: they scroll with the content.
                if typeSize.isAccessibilitySize {
                    VStack(spacing: 12) { choices }
                }
            }
        } actions: {
            if !typeSize.isAccessibilitySize { choices }
        }
        .r9SurfaceBackground()
        #if targetEnvironment(simulator)
            // A development aid: `-ApassyJoinLink <link>` goes on into the join flow.
            .task {
                if UserDefaults.standard.string(forKey: "ApassyJoinLink") != nil { root.addVault(); root.joinTeam() }
            }
        #endif
    }

    private var divider: some View {
        Rectangle().fill(R9.stroke).frame(height: 1).padding(.horizontal, R9.inset)
    }

    @ViewBuilder private var choices: some View {
        Button {
            root.addVault()
            root.createVault()
        } label: {
            Label("Create a Vault", systemImage: "plus")
        }
        .buttonStyle(R9PrimaryButtonStyle())
        .accessibilityIdentifier("welcome.create")
        Button {
            root.addVault()
            root.addICloudVault()
        } label: {
            Label("iCloud · Free", systemImage: "icloud")
        }
        .buttonStyle(R9SecondaryButtonStyle())
        Button {
            root.addVault()
            root.joinTeam()
        } label: {
            Label("From your Mac", systemImage: "macbook.and.iphone")
        }
        .buttonStyle(R9SecondaryButtonStyle())
        Button("Approve agent runs") { root.approveOnly() }
            .buttonStyle(R9SecondaryButtonStyle())
            .accessibilityIdentifier("welcome.approve")
        // Try the app without a Mac: a vault of sample data in memory (`AppShell`).
        Button {
            root.tryDemo()
        } label: {
            Label("Try the Demo", systemImage: "theatermasks")
        }
        .buttonStyle(R9SecondaryButtonStyle())
        .accessibilityHint("Opens a vault of sample data. Nothing is saved.")
        .accessibilityIdentifier("welcome.tryDemo")
    }
}

private struct WelcomePoint: View {
    let symbol: String
    let text: String
    /// One width for every symbol, so the texts start at the same x.
    @ScaledMetric(relativeTo: .callout) private var iconWidth: CGFloat = 28

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: symbol)
                .foregroundStyle(R9.mut)
                .frame(width: iconWidth)
                .accessibilityHidden(true)
            Text(text)
                .foregroundStyle(R9.fg)
                .fixedSize(horizontal: false, vertical: true)
        }
        .font(.callout)
        .padding(.horizontal, R9.inset)
        .padding(.vertical, 12)
        .frame(maxWidth: .infinity, minHeight: R9.rowHeight, alignment: .leading)
    }
}
