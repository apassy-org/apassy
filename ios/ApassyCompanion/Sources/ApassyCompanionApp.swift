// Apassy on the iPhone (ADR 0020, ADR 0023).
//
// The app holds the owner's vault (it syncs with the Mac through the relay), and approves the runs
// that wait on the Mac. A secret leaves the vault only for the owner, after Face ID or the
// passphrase, each time. The app writes no secret and no command to disk or to a log, drops
// revealed values when it leaves the screen, and covers its content whenever it is not active
// (except behind its own system prompts), so the app switcher shows nothing of it.

import AuthenticationServices
import ApassyCompanionKit
import SwiftUI

@main
struct ApassyCompanionApp: App {
    @UIApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @State private var shell = AppShell()

    var body: some Scene {
        WindowGroup {
            AppShellView(shell: shell)
        }
    }
}

/// The welcome, the join flow, the companion alone, or the vault: its lock screen or its tabs.
/// The scene phase, the credential exchange, and the end of the Face ID window are handled by
/// `AppShellView`, for both roots.
struct RootView: View {
    let root: RootModel

    var body: some View {
        Group {
            switch root.screen {
            case .starting:
                // The picture of the privacy cover and of the lock screen while Face ID asks, so
                // the launch goes from it to the vault with nothing in between.
                PrivacyCoverView()
                    .task { await root.start() }
            case .failed(let message):
                ContentUnavailableView {
                    Label("Apassy cannot open the vault", systemImage: "exclamationmark.triangle")
                } description: {
                    Text(message)
                } actions: {
                    Button("Try again") { Task { await root.start() } }
                        .buttonStyle(.borderedProminent)
                    // Without the core no vault opens; a Mac paired on Wi-Fi still sends its runs.
                    if root.companionIsPaired {
                        Button("Approve agent runs") { root.showCompanion() }
                            .buttonStyle(.bordered)
                    }
                }
            case .welcome:
                AppWelcomeView()
            case .addVault:
                AddVaultChoiceView()
            case .iCloud(let model):
                ICloudVaultFlowView(model: model)
            case .connectVault(let model):
                ConnectVaultFlowView(model: model, onJoin: root.joinFromConnectVault)
            case .join(let model):
                JoinFlowView(model: model)
            case .companion:
                CompanionOnlyView()
            case .vault:
                if let vault = root.vault {
                    Group {
                        if vault.isUnlocked {
                            VaultTabView()
                                #if DEBUG && targetEnvironment(simulator)
                                    .syncPreviewSeed(vault)
                                #endif
                        } else {
                            LockView()
                        }
                    }
                    .environment(vault)
                }
            }
        }
        .demoBanner(root)
        .environment(root)
        .onChange(of: root.companionIsPaired) { _, paired in
            if paired { root.companionPairingFinished() }
        }
        // The passphrase prompt of the owner check shows in a window of its own, above sheets.
        .onChange(of: root.vault?.gate.prompt?.id, initial: true) {
            OwnerPromptWindow.shared.update(root.vault?.gate)
        }
    }
}

/// No vault on this iPhone: the approval of runs, with Settings to add a vault later.
struct CompanionOnlyView: View {
    @Environment(RootModel.self) private var root
    @State private var showsSettings = false

    var body: some View {
        ApprovalsView(app: root.companion, onSettings: { showsSettings = true })
            .safeAreaInset(edge: .top, spacing: 0) {
                // Before pairing, the owner can still go back and add a vault instead.
                if !root.companionIsPaired {
                    HStack {
                        Button("Back", systemImage: "chevron.backward") { root.leaveCompanionPairing() }
                        Spacer()
                        Button("Add your vault") { root.addVault() }
                    }
                    .buttonStyle(.glass)
                    .padding(.horizontal, 16)
                    .padding(.top, 4)
                    .padding(.bottom, 8)
                    // Opaque, so the page does not show through between the buttons.
                    .background(R9.bg)
                    .overlay(alignment: .bottom) {
                        Rectangle().fill(R9.stroke).frame(height: 1).accessibilityHidden(true)
                    }
                }
            }
            .companionPolling(root.companion)
            .sheet(isPresented: $showsSettings) {
                SettingsView()
                    .environment(root)
            }
    }
}
