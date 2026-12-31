import ApassyVaultKit
import AuthenticationServices
import SwiftUI

/// Settings > General: notifications, the vault and the other vaults, AutoFill, import and export,
/// and removing the vault from this iPhone. The plan of Apassy Connect shows on its own page.
struct GeneralSettingsView: View {
    /// Closes the Settings sheet (`dismiss` here would only go back to the root).
    let close: DismissAction
    @Environment(RootModel.self) private var root

    var body: some View {
        R9Form {
            if let questions = root.questions {
                RequestsNotificationSettings(model: questions)
                    .tint(R9.blue)
            }
            if let vault = root.vault, vault.hasVault, vault.isUnlocked {
                GeneralVaultSections(vault: vault, close: close)
            } else {
                Section {
                    Text("No vault is on this iPhone. Create one, or add yours, to see your logins and keys here.")
                    Button("Add a vault", systemImage: "plus") {
                        close()
                        root.addVault()
                    }
                } header: {
                    R9SectionHeader("Vault")
                }
            }
        }
        .navigationTitle("General")
        .navigationBarTitleDisplayMode(.inline)
    }
}

// MARK: Apassy Connect row
// Plan s7 section 6 (App Store Review Guideline 3.1): this block shows text only. No Button, Link,
// NavigationLink, menu, gesture, URL, price, or currency; `ConnectPlanRowTests` reads this block of
// the source and fails on any of them. The texts come from `ConnectPlanRow` (VaultText.swift).

/// The plan of Settings > Apassy Connect: the plan of the account of this iPhone ("Connect Personal ·
/// renews 3 Dec 2026", …) and "Managed in Apassy on your Mac", as text.
struct ConnectPlanSection: View {
    /// The Connect status of this iPhone (`connect_status`), nil until it is known.
    let status: ConnectStatus?
    /// The last `connect_status` failed.
    let failed: Bool

    var body: some View {
        let content = ConnectPlanRow.content(status, failed: failed)
        Section {
            VStack(alignment: .leading, spacing: 4) {
                Text(verbatim: content.value)
                ForEach(content.lines, id: \.self) { line in
                    Text(verbatim: line)
                        .font(.footnote)
                        .foregroundStyle(R9.mut)
                }
            }
            .accessibilityElement(children: .combine)
            .accessibilityIdentifier("connect.plan")
        } header: {
            R9SectionHeader("Plan")
        }
    }
}

// MARK: End of the Apassy Connect row

/// The sections of General for an unlocked vault.
private struct GeneralVaultSections: View {
    let vault: VaultModel
    let close: DismissAction
    @Environment(RootModel.self) private var root
    @Environment(\.scenePhase) private var scenePhase

    @State private var working = false
    @State private var confirmingRemove = false
    @State private var removeError: VaultError?
    @State private var autoFillOn: Bool?
    @State private var autoFillError: String?

    var body: some View {
        Group {
            Section {
                if vault.vaults.count > 1 {
                    Picker(
                        "Vault",
                        selection: Binding(
                            get: { vault.vault?.id ?? "" },
                            set: { id in
                                close()
                                Task { await vault.select(vaultID: id) }
                            })
                    ) {
                        ForEach(vault.vaults) { Text($0.name).tag($0.id) }
                    }
                } else {
                    LabeledContent("Name", value: vault.vault?.name ?? "")
                }
                Button("Add another vault", systemImage: "plus") {
                    close()
                    root.addVault()
                }
            } header: {
                R9SectionHeader("Vault")
            }
            if root.isDemo { demoAutoFill } else { autoFill }
            Section {
                if let exchange = root.exchange {
                    NavigationLink {
                        CredentialExchangeView(model: exchange, mode: .exporting)
                    } label: {
                        Label("Move to another app", systemImage: "arrow.left.arrow.right")
                    }
                } else if root.isDemo {
                    // The demo moves nothing to or from another app.
                    Button("Move to another app", systemImage: "arrow.left.arrow.right") {
                        root.showNotAvailableInDemo()
                    }
                }
                NavigationLink {
                    DuplicatesView(vault: vault)
                } label: {
                    Label("Find duplicates", systemImage: "square.on.square")
                }
            } header: {
                R9SectionHeader("Import and export")
            } footer: {
                Text(
                    root.isDemo
                        ? "Import, export, and moving to another app are not available in the demo. Find duplicates works on the sample data."
                        : root.exchange == nil
                        ? "Find duplicates merges items that hold the same credential. The others go to the archive."
                        : "Logins, one-time passwords, and passkeys move between Apassy and another app through iOS, after Face ID. To import, start the export in the other app and pick Apassy. Find duplicates merges items that hold the same credential; the others go to the archive."
                )
            }
            Section {
                Button(
                    isOnlyCopy
                        ? "Delete “\(vault.vault?.name ?? "")”" : "Remove “\(vault.vault?.name ?? "")” from this iPhone", role: .destructive) {
                    if root.isDemo { root.showNotAvailableInDemo() } else { confirmingRemove = true }
                }
                .disabled(working)
            } header: {
                R9SectionHeader("Remove vault")
            } footer: {
                Text(
                    isOnlyCopy
                        ? RemovalLoss.onlyCopy.message(name: vault.vault?.name ?? "")
                        : vault.vault?.isICloud == true
                        ? "This removes the local vault and stored passphrase. The file in iCloud Drive stays."
                        : vault.vault?.isConnect == true
                            ? "This removes the vault from this iPhone. You can open it from your account again."
                            : "This removes the vault from this iPhone and from the relay. The vault stays on your Macs.")
            }
        }
        .confirmationDialog(
            vault.removalLoss.title(name: vault.vault?.name ?? ""), isPresented: $confirmingRemove,
            titleVisibility: .visible
        ) {
            // What this button says is what the owner accepts.
            let loss = vault.removalLoss
            Button(loss.button, role: .destructive) { remove(force: false, accepting: loss) }
        } message: {
            Text(
                vault.removalLoss != .nothing
                    ? vault.removalLoss.message(name: vault.vault?.name ?? "")
                    : vault.vault?.isICloud == true
                    ? "This removes the local vault, sync state, and stored passphrase. The file in iCloud Drive stays."
                    : "This removes the vault, sync state, and stored passphrase from this iPhone. Your Macs keep the vault."
            )
        }
        .alert(
            vault.vault?.isConnect == true ? "The vault was not removed" : "The relay did not answer",
            isPresented: Binding(get: { removeError != nil }, set: { if !$0 { removeError = nil } }),
            presenting: removeError
        ) { _ in
            Button("Remove anyway", role: .destructive) { remove(force: true) }
            Button("Cancel", role: .cancel) {}
        } message: { error in
            Text(
                vault.vault?.isConnect == true
                    ? "\(error.message) Remove anyway deletes the vault on this iPhone."
                    : "\(error.message) Remove anyway deletes the vault on this iPhone, and the relay keeps listing this iPhone until a Mac removes it (Devices… > Remove)."
            )
        }
    }

    /// The demo keeps the texts of a vault that has other copies: it removes nothing.
    private var isOnlyCopy: Bool { vault.vault?.isOnlyCopy == true && !root.isDemo }

    // MARK: AutoFill

    /// The demo gives iOS no item, so AutoFill never shows one: nothing to set up.
    private var demoAutoFill: some View {
        Section {
            Text(
                "AutoFill is not available in the demo. The sample items stay inside the app: Safari and other apps never see them."
            )
            .foregroundStyle(R9.mut)
        } header: {
            R9SectionHeader("AutoFill")
        }
    }

    private var autoFill: some View {
        Section {
            Text(
                "Apassy can fill your passwords and one-time codes, sign in with passkeys, and save new passkeys in Safari and in apps. Turn on Apassy in Settings > General > AutoFill & Passwords. Using a credential requires an owner check with device authentication or the vault passphrase."
            )
            LabeledContent("AutoFill", value: autoFillOn == nil ? "Checking" : (autoFillOn == true ? "On" : "Off"))
            Button("Open AutoFill settings", systemImage: "gear") {
                Task {
                    do { try await ASSettingsHelper.openCredentialProviderAppSettings() } catch {
                        autoFillError =
                            "AutoFill settings could not open. Open Settings > General > AutoFill & Passwords and turn on Apassy."
                    }
                }
            }
            if let autoFillError {
                Label(autoFillError, systemImage: "exclamationmark.triangle")
                    .foregroundStyle(R9.mut)
            }
        } header: {
            R9SectionHeader("AutoFill")
        }
        .task(id: scenePhase) {
            autoFillOn = await ASCredentialIdentityStore.shared.state().isEnabled
        }
    }

    // MARK: Actions

    private func remove(force: Bool, accepting: RemovalLoss = .nothing) {
        working = true
        Task {
            defer { working = false }
            do {
                try await vault.removeVault(force: force, accepting: accepting)
                close()
                root.didRemoveVault()
            } catch let error as VaultError where !force && (error.code == .relayUnreachable || error.code == .locked) {
                removeError = error
            } catch let error as VaultError where error.code == .cancelled {
                // The owner did not confirm: nothing happened.
            } catch {
                vault.alert = error.localizedDescription
            }
        }
    }
}
