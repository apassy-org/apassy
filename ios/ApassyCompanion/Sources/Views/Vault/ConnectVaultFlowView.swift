import ApassyVaultKit
import SwiftUI

/// Open a vault of the Apassy Connect account of this iPhone (`ConnectVaultModel`): the vaults of
/// the account, the passphrase, and Face ID.
struct ConnectVaultFlowView: View {
    let model: ConnectVaultModel
    /// "Connect to your Mac" when this iPhone is on no account.
    let onJoin: () -> Void
    @Environment(\.scenePhase) private var scenePhase
    @State private var passphrase = ""
    @FocusState private var focused: Bool

    var body: some View {
        PairingScreen(scrollsActions: types) {
            VStack(spacing: 24) {
                content
                if let message = model.message {
                    CalloutView(symbol: "exclamationmark.triangle.fill", tint: R9.warn, text: message)
                        .accessibilityIdentifier("connectVault.message")
                }
            }
        } actions: {
            actions
        }
        .r9SurfaceBackground()
        .task { await model.load() }
        .onChange(of: model.step) { passphrase = "" }
        .onChange(of: scenePhase) { _, phase in
            if phase == .background { passphrase = "" }
        }
        .onDisappear { passphrase = "" }
    }

    private var types: Bool {
        if case .passphrase = model.step { true } else { false }
    }

    @ViewBuilder private var content: some View {
        switch model.step {
        case .loading:
            waiting("Loading your vaults")
        case .notSignedIn:
            PairingHero(
                symbol: "person.crop.circle", title: "Connect to your Mac first",
                message: "This iPhone is not on your Apassy Connect account yet.")
        case .choose(let vaults) where vaults.isEmpty:
            PairingHero(
                symbol: "tray", title: "No vaults yet",
                message: "On your Mac, turn on Apassy Connect sync for a vault.")
        case .choose(let vaults):
            PairingHero(symbol: "lock.rectangle.stack", title: "Choose a vault")
            R9Card {
                ForEach(vaults) { vault in
                    if vault.id != vaults.first?.id {
                        Rectangle().fill(R9.stroke).frame(height: 1).padding(.horizontal, R9.inset)
                    }
                    ConnectVaultRow(vault: vault) { Task { await model.choose(vault) } }
                }
            }
        case .failed(let message):
            PairingHero(
                symbol: "exclamationmark.triangle.fill", tint: R9.warn, title: "Your vaults did not load",
                message: message)
        case .downloading(let vault):
            waiting("Downloading “\(vault.name)”")
        case .passphrase(let vault):
            PairingHero(symbol: "key.fill", title: "Open “\(vault.name)”", message: "Type the passphrase of this vault.")
            SecureField("Passphrase", text: $passphrase)
                .textFieldStyle(.roundedBorder)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .submitLabel(.go)
                .focused($focused)
                .disabled(model.isWorking)
                .onSubmit(open)
                .onAppear { focused = true }
                .accessibilityIdentifier("connectVault.passphrase")
        case .faceID:
            PairingHero(
                symbol: model.biometry.symbol, title: "Unlock with \(model.biometry.name)?",
                message: "Apassy keeps the passphrase in the keychain of this iPhone.")
        case .done(let entry):
            PairingHero(
                symbol: "checkmark.seal.fill", tint: R9.ok, title: "“\(entry.name)” is on this iPhone",
                message: "It syncs through Apassy Connect.")
        case .cancelled:
            ProgressView()
        }
    }

    @ViewBuilder private var actions: some View {
        switch model.step {
        case .loading, .choose:
            cancel
        case .notSignedIn:
            Button(action: onJoin) { Label("Scan the code of your Mac", systemImage: "qrcode.viewfinder") }
                .buttonStyle(R9PrimaryButtonStyle())
            cancel
        case .failed:
            Button("Try again") { Task { await model.load() } }
                .buttonStyle(R9PrimaryButtonStyle())
            cancel
        case .downloading:
            another
            cancel
        case .passphrase:
            Button(action: open) {
                if model.isWorking {
                    ProgressView().tint(.white).accessibilityLabel("Opening the vault")
                } else {
                    Text("Open the vault")
                }
            }
            .buttonStyle(R9PrimaryButtonStyle())
            .disabled(model.isWorking || passphrase.isEmpty)
            .accessibilityIdentifier("connectVault.open")
            another
            cancel
        case .faceID:
            Button("Unlock with \(model.biometry.name)") { model.turnOnFaceID() }
                .buttonStyle(R9PrimaryButtonStyle())
            Button("Not now") { model.notNow() }
                .buttonStyle(R9SecondaryButtonStyle())
        case .done:
            Button("Continue") { model.complete() }
                .buttonStyle(R9PrimaryButtonStyle())
        case .cancelled:
            EmptyView()
        }
    }

    private func waiting(_ title: String) -> some View {
        VStack(spacing: 24) {
            ProgressView().controlSize(.extraLarge)
            Text(title).font(.title3.bold()).foregroundStyle(R9.fg).multilineTextAlignment(.center)
        }
        .accessibilityElement(children: .combine)
    }

    private var another: some View {
        Button("Choose another vault") { model.chooseAnother() }
            .buttonStyle(R9SecondaryButtonStyle())
            .disabled(model.isWorking)
    }

    @ViewBuilder private var cancel: some View {
        LockNotice()
        Button("Cancel") {
            passphrase = ""
            Task { await model.cancel() }
        }
        .buttonStyle(R9SecondaryButtonStyle())
    }

    private func open() {
        let typed = passphrase
        guard !typed.isEmpty else { return }
        passphrase = ""
        Task { await model.open(passphrase: typed) }
    }
}

/// A vault of the account. Only one that this iPhone can open is a button that works.
private struct ConnectVaultRow: View {
    let vault: ConnectVault
    let choose: () -> Void

    private var detail: String? {
        switch vault.state {
        case .ready: nil
        case .here: "On this iPhone"
        case .waiting: "Open it on your Mac once"
        case .shared: "Shared vaults open on your Mac only"
        case .unknown: "Update Apassy to open it"
        }
    }

    var body: some View {
        Button(action: choose) {
            HStack(spacing: R9RowIcon.spacing) {
                R9RowIcon("lock")
                VStack(alignment: .leading, spacing: 2) {
                    Text(vault.name).foregroundStyle(vault.state == .ready ? R9.fg : R9.mut)
                    if let detail { Text(detail).font(.subheadline).foregroundStyle(R9.mut) }
                }
                Spacer(minLength: 4)
                if vault.state == .ready {
                    Image(systemName: "chevron.forward").foregroundStyle(R9.mut).accessibilityHidden(true)
                }
            }
            .padding(.horizontal, R9.inset)
            .padding(.vertical, 8)
            .frame(maxWidth: .infinity, minHeight: R9.rowHeight, alignment: .leading)
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
        .disabled(vault.state != .ready)
        .accessibilityIdentifier("connectVault.\(vault.vaultID)")
    }
}
