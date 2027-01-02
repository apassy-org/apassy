import ApassyVaultKit
import SwiftUI

/// No vault and no pairing yet: each way in says what it gives.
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
                    Text("Your passwords, keys, and codes in one vault.")
                        .foregroundStyle(R9.mut)
                }
                .multilineTextAlignment(.center)
                // Five buttons of very large text fill the screen: they scroll, before the details.
                if typeSize.isAccessibilitySize {
                    VStack(spacing: 12) { choices }
                }
                R9Card {
                    WelcomePoint(
                        symbol: "lock.iphone", text: "The vault is encrypted on this iPhone with your passphrase.")
                    divider
                    WelcomePoint(symbol: "key.fill", text: "Fill passwords in Safari and in apps with AutoFill.")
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
            Label("Create a vault", systemImage: "plus")
        }
        .buttonStyle(R9PrimaryButtonStyle())
        .accessibilityIdentifier("welcome.create")
        Button {
            root.addVault()
            root.addICloudVault()
        } label: {
            Label("Open from iCloud Drive", systemImage: "icloud")
        }
        .buttonStyle(R9SecondaryButtonStyle())
        Button {
            root.addVault()
            root.joinTeam()
        } label: {
            Label("Add a vault from your Mac", systemImage: "macbook.and.iphone")
        }
        .buttonStyle(R9SecondaryButtonStyle())
        Button {
            root.approveOnly()
        } label: {
            Label("Receive requests from your Mac", systemImage: "bell")
        }
        .buttonStyle(R9SecondaryButtonStyle())
        .accessibilityIdentifier("welcome.approve")
        // Try the app without a Mac: a vault of sample data in memory (`AppShell`).
        Button {
            root.tryDemo()
        } label: {
            Label("Try the demo", systemImage: "theatermasks")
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
