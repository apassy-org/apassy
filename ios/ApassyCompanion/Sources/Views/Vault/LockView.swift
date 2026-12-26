import ApassyVaultKit
import SwiftUI

/// The locked vault. With the passphrase stored behind Face ID, Face ID asks first, over the cover
/// of the app (the picture of the app switcher), so a return to the app shows no other screen
/// before the vault opens. The passphrase field shows only when Face ID did not open the vault, or
/// when Face ID unlock is off.
struct LockView: View {
    @Environment(VaultModel.self) private var vault
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.dynamicTypeSize) private var typeSize
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var passphrase = ""
    @State private var prompted = false
    @FocusState private var focused: Bool

    private var offersFaceID: Bool { vault.faceIDUnlockOn && vault.hasStoredPassphrase }

    /// When the lock screen starts the Face ID try.
    private struct FaceIDTry: Equatable {
        let active: Bool
        let waits: Bool
    }

    var body: some View {
        ZStack {
            if vault.showsPassphraseField {
                passphraseScreen
                    .transition(.opacity)
            } else {
                LockCover(isUnlocking: vault.isUnlocking)
                    .transition(.opacity)
            }
        }
        .animation(reduceMotion ? nil : .easeOut(duration: 0.2), value: vault.showsPassphraseField)
        // Face ID once each time the lock screen shows while the app is active (a prompt cannot
        // show in the background), and again after each return to the app.
        .onChange(of: FaceIDTry(active: scenePhase == .active, waits: vault.waitsForFaceIDTry), initial: true) {
            _, key in
            guard key.active, key.waits else { return }
            Task { await vault.unlockWithFaceIDFirst() }
        }
        .onChange(of: scenePhase) { _, phase in
            if phase == .background { passphrase = "" }
        }
        .onChange(of: vault.isUnlocked) { _, unlocked in
            if !unlocked { passphrase = "" }
        }
        .onChange(of: vault.unlockMessage) { _, message in
            if let message { AccessibilityNotification.Announcement(message).post() }
        }
        #if targetEnvironment(simulator)
            // A development aid: `-ApassyUnlockPassphrase <synthetic passphrase>` unlocks once
            // at launch, where nobody types.
            .task {
                guard !prompted, let typed = UserDefaults.standard.string(forKey: "ApassyUnlockPassphrase")
                else { return }
                prompted = true
                await vault.unlock(passphrase: typed)
            }
        #endif
    }

    /// The passphrase, with "Unlock with Face ID" to try again.
    private var passphraseScreen: some View {
        PairingScreen {
            VStack(spacing: 24) {
                Image("CoverIcon")
                    .resizable()
                    .scaledToFit()
                    .frame(width: 88)
                    .clipShape(.rect(cornerRadius: 20, style: .continuous))
                    .accessibilityHidden(true)
                VStack(spacing: 6) {
                    Text(vault.vault?.name ?? "Apassy")
                        .font(.title.bold())
                        .foregroundStyle(R9.fg)
                        .multilineTextAlignment(.center)
                        .accessibilityAddTraits(.isHeader)
                    Label("Locked", systemImage: "lock.fill")
                        .font(.subheadline)
                        .foregroundStyle(R9.mut)
                }
                R9Card {
                    if vault.vaults.count > 1 {
                        vaultPicker
                        Rectangle().fill(R9.stroke).frame(height: 1).padding(.horizontal, R9.inset)
                    }
                    passphraseField
                        .padding(R9.inset)
                }
            }
        } actions: {
            if offersFaceID {
                Button {
                    Task { await vault.unlockWithFaceID() }
                } label: {
                    Label("Unlock with \(vault.gate.biometry.name)", systemImage: vault.gate.biometry.symbol)
                }
                .buttonStyle(R9PrimaryButtonStyle())
                .disabled(vault.isUnlocking)
                unlockButton.buttonStyle(R9SecondaryButtonStyle())
            } else {
                unlockButton.buttonStyle(R9PrimaryButtonStyle())
            }
        }
        .r9SurfaceBackground()
        // The field shows because the passphrase is needed: the keyboard comes up with it, and
        // again when the app comes back to it.
        .task(id: scenePhase == .active) {
            if scenePhase == .active { focused = true }
        }
    }

    private var unlockButton: some View {
        Button(action: unlock) {
            if vault.isUnlocking {
                ProgressView()
                    .tint(offersFaceID ? R9.fg : .white)
                    .accessibilityLabel("Unlocking")
            } else {
                Text("Unlock")
            }
        }
        .disabled(vault.isUnlocking || passphrase.isEmpty)
    }

    private var passphraseField: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Passphrase")
                .font(.subheadline)
                .foregroundStyle(R9.mut)
                .accessibilityHidden(true)
            SecureField("Passphrase", text: $passphrase, prompt: Text(verbatim: ""))
                .textFieldStyle(.plain)
                .font(.body)
                .foregroundStyle(R9.fg)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .submitLabel(.go)
                .focused($focused)
                .onSubmit(unlock)
                .disabled(vault.isUnlocking)
                .accessibilityLabel("Passphrase")
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
                .frame(minHeight: R9.buttonHeight)
                .background(R9.raised, in: .rect(cornerRadius: 9, style: .continuous))
                .overlay {
                    RoundedRectangle(cornerRadius: 9, style: .continuous)
                        .strokeBorder(focused ? R9.link : R9.edge, lineWidth: focused ? 2 : 1)
                        .allowsHitTesting(false)
                }
                // The margin of the field is part of its touch target.
                .contentShape(.rect)
                .onTapGesture { focused = true }
            if let message = vault.unlockMessage {
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    Image(systemName: "exclamationmark.circle.fill").accessibilityHidden(true)
                    Text(message)
                }
                .foregroundStyle(R9.bad)
            } else {
                Text("Type the passphrase of “\(vault.vault?.name ?? "")”.")
                    .foregroundStyle(R9.mut)
            }
            if let hint = vault.gate.passphraseHint {
                Text(hint)
                    .foregroundStyle(R9.mut)
            }
        }
        .font(.footnote)
        .fixedSize(horizontal: false, vertical: true)
    }

    private var vaultPicker: some View {
        let layout = typeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: 4))
            : AnyLayout(HStackLayout(spacing: 12))
        return layout {
            Text("Vault")
                .foregroundStyle(R9.mut)
                .accessibilityHidden(true)
            if !typeSize.isAccessibilitySize { Spacer(minLength: 0) }
            Picker(
                "Vault",
                selection: Binding(
                    get: { vault.vault?.id ?? "" },
                    set: { id in Task { await vault.select(vaultID: id) } })
            ) {
                ForEach(vault.vaults) { entry in
                    Text(entry.name).tag(entry.id)
                }
            }
            .pickerStyle(.menu)
            .labelsHidden()
            .tint(R9.link)
        }
        .padding(.horizontal, R9.inset)
        .padding(.vertical, 6)
        .frame(maxWidth: .infinity, minHeight: R9.rowHeight, alignment: .leading)
    }

    private func unlock() {
        let typed = passphrase
        guard !typed.isEmpty else { return }
        passphrase = ""
        Task {
            await vault.unlock(passphrase: typed)
            // The field was disabled during the check, so it lost the focus: type again at once.
            if !vault.isUnlocked, vault.showsPassphraseField { focused = true }
        }
    }
}

/// The lock screen while Face ID asks by itself: the privacy cover, so the return to the app shows
/// the same picture as the app switcher until the vault opens, and a spinner while it opens.
private struct LockCover: View {
    let isUnlocking: Bool

    var body: some View {
        PrivacyCoverView()
            .overlay {
                if isUnlocking {
                    ProgressView()
                        .offset(y: 110)
                        .accessibilityLabel("Unlocking")
                }
            }
    }
}

/// A button style chosen at run time.
struct AnyPrimitiveButtonStyle: PrimitiveButtonStyle {
    private let make: (Configuration) -> AnyView

    init<Style: PrimitiveButtonStyle>(_ style: Style) {
        make = { AnyView(style.makeBody(configuration: $0)) }
    }

    func makeBody(configuration: Configuration) -> some View {
        make(configuration)
    }
}
